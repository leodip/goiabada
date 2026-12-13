package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/dpop"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

const (
	forgetTestIssuer        = "https://auth.example.com"
	forgetTestManagementID  = "0123456789abcdef0123456789abcdef"
	forgetTestManagementID2 = "fedcba9876543210fedcba9876543210"
)

func forgetTestSettings() *record.Settings {
	return &record.Settings{
		ID:                                      1,
		Issuer:                                  forgetTestIssuer,
		UserSessionIdleTimeoutInSeconds:         3600,
		UserSessionMaxLifetimeInSeconds:         86400,
		RememberBrowserEnabled:                  true,
		RememberBrowserLifetimeDays:             30,
		ImplicitFlowEnabled:                     false,
		ResourceOwnerPasswordCredentialsEnabled: false,
	}
}

func forgetTestUserToken(sub, scope, clientIdentifier string, clientID int64, authGen int64) oauth.JWTToken {
	return oauth.JWTToken{
		Header: map[string]interface{}{"typ": issuance.AccessTokenHeaderType},
		Claims: map[string]interface{}{
			"iss":                   forgetTestIssuer,
			"sub":                   sub,
			"scope":                 scope,
			"client_id":             clientIdentifier,
			"client_internal_id":    float64(clientID),
			"auth_time":             float64(1700000000),
			"iat":                   float64(1700000100),
			"exp":                   float64(time.Date(2026, time.June, 10, 13, 0, 0, 0, time.UTC).Unix()),
			"jti":                   "jti-user-1",
			"auth_state_generation": float64(authGen),
		},
	}
}

func forgetTestMachineToken(clientIdentifier string, clientID int64, scope string) oauth.JWTToken {
	return oauth.JWTToken{
		Header: map[string]interface{}{"typ": issuance.AccessTokenHeaderType},
		Claims: map[string]interface{}{
			"iss":                forgetTestIssuer,
			"sub":                clientIdentifier,
			"scope":              scope,
			"client_id":          clientIdentifier,
			"client_internal_id": float64(clientID),
			"iat":                float64(1700000100),
			"exp":                float64(time.Date(2026, time.June, 10, 13, 0, 0, 0, time.UTC).Unix()),
			"jti":                "jti-machine-1",
		},
	}
}

func forgetTestAccountRequest(method, path, managementID string, token oauth.JWTToken, actingUserID, clientID int64, withDPoP bool) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	if managementID != "" {
		req.SetPathValue("managementId", managementID)
	}
	ctx := reqctx.WithSettings(req.Context(), forgetTestSettings())
	ctx = reqctx.WithValidatedToken(ctx, token)
	if actingUserID > 0 {
		ctx = reqctx.WithActingUserID(ctx, actingUserID)
	}
	if clientID > 0 {
		ctx = reqctx.WithValidatedClientID(ctx, clientID)
	}
	if withDPoP {
		ctx = reqctx.WithDPoPProof(ctx, &dpop.Proof{Thumbprint: "jkt-1"})
	}
	return req.WithContext(ctx)
}

func forgetTestAdminRequest(method, path, targetIDStr, managementID string, token oauth.JWTToken, actingUserID, clientID int64, withDPoP bool) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	if targetIDStr != "" {
		req.SetPathValue("id", targetIDStr)
	}
	if managementID != "" {
		req.SetPathValue("managementId", managementID)
	}
	ctx := reqctx.WithSettings(req.Context(), forgetTestSettings())
	ctx = reqctx.WithValidatedToken(ctx, token)
	if actingUserID > 0 {
		ctx = reqctx.WithActingUserID(ctx, actingUserID)
	}
	if clientID > 0 {
		ctx = reqctx.WithValidatedClientID(ctx, clientID)
	}
	if withDPoP {
		ctx = reqctx.WithDPoPProof(ctx, &dpop.Proof{Thumbprint: "jkt-1"})
	}
	return req.WithContext(ctx)
}

// expectLiveUserTokenOnTx registers the liveness.AccessTokenTx reads on tx for a live user-bound
// offline token carrying grant_id = "" (checked by jti) and heldScopes.
func expectLiveUserTokenOnTx(db *datamocks.Database, tx *sql.Tx, client *record.Client, user *record.User, heldScopes []string, needsPermRenames bool) {
	db.On("GetClientByClientIdentifier", mock.Anything, tx, client.ClientIdentifier).Return(client, nil).Once()
	db.On("GetUserBySubject", mock.Anything, tx, user.Subject).Return(user, nil).Once()
	db.On("IsAccessTokenRevoked", mock.Anything, tx, "jti-user-1").Return(false, nil).Once()
	if needsPermRenames {
		db.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, tx, mock.Anything).Return([]record.PermissionRename{}, nil).Once()
	}
	db.On("GetUserPermissionScopes", mock.Anything, tx, user.ID).Return(heldScopes, nil).Once()
}

// expectLiveMachineTokenOnTx registers the liveness.AccessTokenTx reads on tx for a live machine
// (client_credentials) token carrying heldScopes.
func expectLiveMachineTokenOnTx(db *datamocks.Database, tx *sql.Tx, client *record.Client, heldScopes []string, needsPermRenames bool) {
	db.On("GetClientByClientIdentifier", mock.Anything, tx, client.ClientIdentifier).Return(client, nil).Once()
	db.On("IsAccessTokenRevoked", mock.Anything, tx, "jti-machine-1").Return(false, nil).Once()
	if needsPermRenames {
		db.On("GetPermissionRenamesByOldIdentifiers", mock.Anything, tx, mock.Anything).Return([]record.PermissionRename{}, nil).Once()
	}
	db.On("GetClientPermissionScopes", mock.Anything, tx, client.ID).Return(heldScopes, nil).Once()
}

func forgetTestLiveClient(id int64, identifier string, adminAllowed bool) *record.Client {
	implicitOn := true
	return &record.Client{
		ID:                          id,
		ClientIdentifier:            identifier,
		Enabled:                     true,
		IsPublic:                    false,
		AuthorizationCodeEnabled:    true,
		ClientCredentialsEnabled:    true,
		ImplicitGrantEnabled:        &implicitOn,
		AdministrativeScopesAllowed: adminAllowed,
		CreatedAt:                   sql.NullTime{Time: time.Unix(1699999000, 0).UTC(), Valid: true},
	}
}

func assertSuccessTrueBody(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	assert.JSONEq(t, `{"success":true}`, rr.Body.String())
}

func assertNoSensitiveBrowserKeys(t *testing.T, details map[string]interface{}) {
	t.Helper()
	for _, forbidden := range []string{"management_id", "managementId", "browser_name", "browser_os", "user_agent", "session_id", "session_identifier", "cookie", "digest"} {
		assert.NotContains(t, details, forbidden, "audit details must never retain %s", forbidden)
	}
}

func TestHandleAccountRememberedBrowserWrites_LockOrderSuccessAndNoOps(t *testing.T) {
	t.Parallel()
	fixedClock := func() time.Time { return time.Date(2026, time.June, 10, 12, 0, 0, 0, time.UTC) }
	owner := testRememberedBrowserEligibleUser(42, "sub-42")
	client := forgetTestLiveClient(10, "third-party-app", false)
	scope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
	token := forgetTestUserToken(owner.Subject, scope, client.ClientIdentifier, client.ID, owner.AuthStateGeneration)

	t.Run("forget one succeeds with shared admin lock, user/settings/client locks, liveness recheck, and self audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)

		datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, owner.ID).Return(owner, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
		expectLiveUserTokenOnTx(db, tx, client, owner, []string{scope}, false)
		db.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, tx, owner.ID, forgetTestManagementID).Return(true, nil).Once()

		records := recordLoggedEvents(auditLogger)

		req := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/"+forgetTestManagementID, forgetTestManagementID, token, owner.ID, client.ID, false)
		rr := httptest.NewRecorder()
		handleAccountRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		assertSuccessTrueBody(t, rr)
		txCalls := callsOn(db, tx)
		require.GreaterOrEqual(t, len(txCalls), 4)
		assert.Equal(t, []string{
			"AcquireManagePermissionRowForShare",
			"GetUserByIDForUpdate",
			"GetSettingsByIDForShare",
			"GetClientByIDForPolicyShare",
		}, txCalls[:4], "account forget must take shared manage lock -> owner -> settings -> client before ordinary reads")
		assert.Equal(t, "DeleteRememberedBrowserByUserIDAndManagementID", txCalls[len(txCalls)-1])

		require.Len(t, *records, 1)
		ev := (*records)[0]
		assert.Equal(t, audit.EventRememberedBrowserForgotten, ev.event)
		assert.Equal(t, map[string]interface{}{
			"user_id":        owner.ID,
			"reason":         audit.RememberedBrowserReasonForgotten,
			"affected_count": int64(1),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": owner.Subject,
		}, ev.details)
		assertNoSensitiveBrowserKeys(t, ev.details)
		db.AssertExpectations(t)
	})

	t.Run("forget all succeeds and emits forgotten_all summary", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)

		datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, owner.ID).Return(owner, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
		expectLiveUserTokenOnTx(db, tx, client, owner, []string{scope}, false)
		db.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx, owner.ID).Return(int64(3), nil).Once()

		records := recordLoggedEvents(auditLogger)

		req := forgetTestAccountRequest(http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", "", token, owner.ID, client.ID, false)
		rr := httptest.NewRecorder()
		handleAccountRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		assertSuccessTrueBody(t, rr)
		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventRememberedBrowserForgotten, (*records)[0].event)
		assert.Equal(t, map[string]interface{}{
			"user_id":        owner.ID,
			"reason":         audit.RememberedBrowserReasonForgottenAll,
			"affected_count": int64(3),
			"actor_source":   audit.RememberedBrowserActorSourceSelf,
			"logged_in_user": owner.Subject,
		}, (*records)[0].details)
		db.AssertExpectations(t)
	})

	t.Run("malformed management ID still rechecks live authority and returns 200 without delete or audit", func(t *testing.T) {
		t.Parallel()
		for _, rawID := range []string{"not-hex", "0123456789ABCDEF0123456789ABCDEF", "forget-all"} {
			t.Run(rawID, func(t *testing.T) {
				t.Parallel()
				db := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := new(sql.Tx)

				datamocks.ExpectRunInTransaction(db, tx)
				db.On("AcquireManagePermissionRowForShare", mock.Anything, tx).Return(int64(1), nil).Once()
				db.On("GetUserByIDForUpdate", mock.Anything, tx, owner.ID).Return(owner, nil).Once()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
				db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
				expectLiveUserTokenOnTx(db, tx, client, owner, []string{scope}, false)

				req := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/"+rawID, rawID, token, owner.ID, client.ID, false)
				rr := httptest.NewRecorder()
				handleAccountRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

				assertSuccessTrueBody(t, rr)
				db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				db.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				db.AssertExpectations(t)
			})
		}
	})

	t.Run("missing or foreign single ID and empty bulk return 200 without audit", func(t *testing.T) {
		t.Parallel()
		// Single missing/foreign
		db1 := datamocks.NewDatabase(t)
		audit1 := handlersmocks.NewAuditLogger(t)
		tx1 := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db1, tx1)
		db1.On("AcquireManagePermissionRowForShare", mock.Anything, tx1).Return(int64(1), nil).Once()
		db1.On("GetUserByIDForUpdate", mock.Anything, tx1, owner.ID).Return(owner, nil).Once()
		db1.On("GetSettingsByIDForShare", mock.Anything, tx1, int64(1)).Return(forgetTestSettings(), nil).Once()
		db1.On("GetClientByIDForPolicyShare", mock.Anything, tx1, client.ID).Return(client, nil).Once()
		expectLiveUserTokenOnTx(db1, tx1, client, owner, []string{scope}, false)
		db1.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, tx1, owner.ID, forgetTestManagementID2).Return(false, nil).Once()

		req1 := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/"+forgetTestManagementID2, forgetTestManagementID2, token, owner.ID, client.ID, false)
		rr1 := httptest.NewRecorder()
		handleAccountRememberedBrowserDeleteWithClock(db1, audit1, fixedClock).ServeHTTP(rr1, req1)
		assertSuccessTrueBody(t, rr1)
		audit1.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db1.AssertExpectations(t)

		// Empty bulk
		db2 := datamocks.NewDatabase(t)
		audit2 := handlersmocks.NewAuditLogger(t)
		tx2 := new(sql.Tx)
		datamocks.ExpectRunInTransaction(db2, tx2)
		db2.On("AcquireManagePermissionRowForShare", mock.Anything, tx2).Return(int64(1), nil).Once()
		db2.On("GetUserByIDForUpdate", mock.Anything, tx2, owner.ID).Return(owner, nil).Once()
		db2.On("GetSettingsByIDForShare", mock.Anything, tx2, int64(1)).Return(forgetTestSettings(), nil).Once()
		db2.On("GetClientByIDForPolicyShare", mock.Anything, tx2, client.ID).Return(client, nil).Once()
		expectLiveUserTokenOnTx(db2, tx2, client, owner, []string{scope}, false)
		db2.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx2, owner.ID).Return(int64(0), nil).Once()

		req2 := forgetTestAccountRequest(http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", "", token, owner.ID, client.ID, false)
		rr2 := httptest.NewRecorder()
		handleAccountRememberedBrowsersForgetAllPostWithClock(db2, audit2, fixedClock).ServeHTTP(rr2, req2)
		assertSuccessTrueBody(t, rr2)
		audit2.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db2.AssertExpectations(t)
	})
}

func TestHandleAccountRememberedBrowserWrites_PerAttemptAuthorityLossMismatchDisappearanceAndRetry(t *testing.T) {
	t.Parallel()
	fixedClock := func() time.Time { return time.Date(2026, time.June, 10, 12, 0, 0, 0, time.UTC) }
	owner := testRememberedBrowserEligibleUser(42, "sub-42")
	client := forgetTestLiveClient(10, "third-party-app", false)
	scope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier
	token := forgetTestUserToken(owner.Subject, scope, client.ClientIdentifier, client.ID, owner.AuthStateGeneration)

	t.Run("lost manage-account permission inside tx refuses 401 with Bearer or DPoP challenge even for malformed ID", func(t *testing.T) {
		t.Parallel()
		for _, withDPoP := range []bool{false, true} {
			name := "bearer"
			if withDPoP {
				name = "dpop"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				db := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := new(sql.Tx)

				stub := datamocks.ExpectRunInTransaction(db, tx)
				db.On("AcquireManagePermissionRowForShare", mock.Anything, tx).Return(int64(1), nil).Once()
				db.On("GetUserByIDForUpdate", mock.Anything, tx, owner.ID).Return(owner, nil).Once()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
				db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
				// Caller lost authserver:manage-account while waiting!
				expectLiveUserTokenOnTx(db, tx, client, owner, []string{}, false)

				req := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/not-hex", "not-hex", token, owner.ID, client.ID, withDPoP)
				rr := httptest.NewRecorder()
				handleAccountRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

				require.Equal(t, http.StatusUnauthorized, rr.Code)
				require.Error(t, stub.BodyErr, "transaction must roll back on authority loss")
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "INVALID_TOKEN", errResp.ErrorCode)
				if withDPoP {
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `DPoP realm="goiabada"`)
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
				} else {
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `Bearer realm="goiabada", error="invalid_token"`)
				}
				db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				db.AssertExpectations(t)
			})
		}
	})

	t.Run("non-user token and missing scope refused 403 inside tx without mutation", func(t *testing.T) {
		t.Parallel()
		// Machine token carrying manage-account (missing auth_time)
		db1 := datamocks.NewDatabase(t)
		audit1 := handlersmocks.NewAuditLogger(t)
		tx1 := new(sql.Tx)
		machineTok := forgetTestMachineToken(client.ClientIdentifier, client.ID, scope)
		stub1 := datamocks.ExpectRunInTransaction(db1, tx1)
		db1.On("AcquireManagePermissionRowForShare", mock.Anything, tx1).Return(int64(1), nil).Once()
		db1.On("GetUserByIDForUpdate", mock.Anything, tx1, owner.ID).Return(owner, nil).Once()
		db1.On("GetSettingsByIDForShare", mock.Anything, tx1, int64(1)).Return(forgetTestSettings(), nil).Once()
		db1.On("GetClientByIDForPolicyShare", mock.Anything, tx1, client.ID).Return(client, nil).Once()
		expectLiveMachineTokenOnTx(db1, tx1, client, []string{scope}, false)

		req1 := forgetTestAccountRequest(http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", "", machineTok, owner.ID, client.ID, false)
		rr1 := httptest.NewRecorder()
		handleAccountRememberedBrowsersForgetAllPostWithClock(db1, audit1, fixedClock).ServeHTTP(rr1, req1)
		require.Equal(t, http.StatusForbidden, rr1.Code)
		require.Error(t, stub1.BodyErr)
		var resp1 api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr1.Body.Bytes(), &resp1))
		assert.Equal(t, "USER_CONTEXT_REQUIRED", resp1.ErrorCode)
		db1.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
		audit1.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)

		// User token without manage-account scope
		db2 := datamocks.NewDatabase(t)
		audit2 := handlersmocks.NewAuditLogger(t)
		tx2 := new(sql.Tx)
		wrongScopeTok := forgetTestUserToken(owner.Subject, "openid profile", client.ClientIdentifier, client.ID, owner.AuthStateGeneration)
		stub2 := datamocks.ExpectRunInTransaction(db2, tx2)
		db2.On("AcquireManagePermissionRowForShare", mock.Anything, tx2).Return(int64(1), nil).Once()
		db2.On("GetUserByIDForUpdate", mock.Anything, tx2, owner.ID).Return(owner, nil).Once()
		db2.On("GetSettingsByIDForShare", mock.Anything, tx2, int64(1)).Return(forgetTestSettings(), nil).Once()
		db2.On("GetClientByIDForPolicyShare", mock.Anything, tx2, client.ID).Return(client, nil).Once()
		db2.On("GetClientByClientIdentifier", mock.Anything, tx2, client.ClientIdentifier).Return(client, nil).Once()
		db2.On("GetUserBySubject", mock.Anything, tx2, owner.Subject).Return(owner, nil).Once()
		db2.On("IsAccessTokenRevoked", mock.Anything, tx2, "jti-user-1").Return(false, nil).Once()

		req2 := forgetTestAccountRequest(http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", "", wrongScopeTok, owner.ID, client.ID, false)
		rr2 := httptest.NewRecorder()
		handleAccountRememberedBrowsersForgetAllPostWithClock(db2, audit2, fixedClock).ServeHTTP(rr2, req2)
		require.Equal(t, http.StatusForbidden, rr2.Code)
		require.Error(t, stub2.BodyErr)
		var resp2 api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr2.Body.Bytes(), &resp2))
		assert.Equal(t, "INSUFFICIENT_SCOPE", resp2.ErrorCode)
		db2.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
		audit2.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("owner mismatch inside tx fails closed with rollback and no mutation or audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)

		wrongLockedOwner := testRememberedBrowserEligibleUser(42, "sub-other")
		stub := datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, owner.ID).Return(wrongLockedOwner, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
		expectLiveUserTokenOnTx(db, tx, client, owner, []string{scope}, false)

		req := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/"+forgetTestManagementID, forgetTestManagementID, token, owner.ID, client.ID, false)
		rr := httptest.NewRecorder()
		handleAccountRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		require.Error(t, stub.BodyErr)
		db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("deadlock retry resets outcome so already-deleted retry emits no phantom audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx1 := new(sql.Tx)
		tx2 := new(sql.Tx)

		db.On("RunInTransaction", mock.Anything, mock.AnythingOfType("func(*sql.Tx) error")).
			Run(func(args mock.Arguments) {
				fn := args.Get(1).(func(*sql.Tx) error)
				// Attempt 1 runs and succeeds, then deadlocks at commit; RunInTransaction retries with tx2.
				require.NoError(t, fn(tx1))
				require.NoError(t, fn(tx2))
			}).Return(nil).Once()

		for _, pair := range []struct {
			tx      *sql.Tx
			deleted bool
		}{{tx1, true}, {tx2, false}} {
			db.On("AcquireManagePermissionRowForShare", mock.Anything, pair.tx).Return(int64(1), nil).Once()
			db.On("GetUserByIDForUpdate", mock.Anything, pair.tx, owner.ID).Return(owner, nil).Once()
			db.On("GetSettingsByIDForShare", mock.Anything, pair.tx, int64(1)).Return(forgetTestSettings(), nil).Once()
			db.On("GetClientByIDForPolicyShare", mock.Anything, pair.tx, client.ID).Return(client, nil).Once()
			expectLiveUserTokenOnTx(db, pair.tx, client, owner, []string{scope}, false)
			db.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, pair.tx, owner.ID, forgetTestManagementID).Return(pair.deleted, nil).Once()
		}

		req := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/"+forgetTestManagementID, forgetTestManagementID, token, owner.ID, client.ID, false)
		rr := httptest.NewRecorder()
		handleAccountRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		assertSuccessTrueBody(t, rr)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("delete failure rolls back with 500 and emits no audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)

		stub := datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, owner.ID).Return(owner, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
		expectLiveUserTokenOnTx(db, tx, client, owner, []string{scope}, false)
		db.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx, owner.ID).Return(int64(0), errors.New("write failed")).Once()

		req := forgetTestAccountRequest(http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", "", token, owner.ID, client.ID, false)
		rr := httptest.NewRecorder()
		handleAccountRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		require.Error(t, stub.BodyErr)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("token expired at or past post-lock clock refuses 401 without mutation or audit", func(t *testing.T) {
		t.Parallel()
		boundaryUnix := float64(fixedClock().Unix())
		for _, tc := range []struct {
			name     string
			exp      any
			setExp   bool
			withDPoP bool
		}{
			{"exp equals post-lock clock (Bearer)", boundaryUnix, true, false},
			{"exp equals post-lock clock (DPoP)", boundaryUnix, true, true},
			{"exp before post-lock clock", boundaryUnix - 1, true, false},
			{"missing exp claim", nil, false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				db := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := new(sql.Tx)
				tok := forgetTestUserToken(owner.Subject, scope, client.ClientIdentifier, client.ID, owner.AuthStateGeneration)
				if tc.setExp {
					tok.Claims["exp"] = tc.exp
				} else {
					delete(tok.Claims, "exp")
				}

				clockReads := 0
				countingClock := func() time.Time {
					clockReads++
					return fixedClock()
				}

				stub := datamocks.ExpectRunInTransaction(db, tx)
				db.On("AcquireManagePermissionRowForShare", mock.Anything, tx).Return(int64(1), nil).Once()
				db.On("GetUserByIDForUpdate", mock.Anything, tx, owner.ID).Return(owner, nil).Once()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
				db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()

				req := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/"+forgetTestManagementID, forgetTestManagementID, tok, owner.ID, client.ID, tc.withDPoP)
				rr := httptest.NewRecorder()
				handleAccountRememberedBrowserDeleteWithClock(db, auditLogger, countingClock).ServeHTTP(rr, req)

				require.Equal(t, http.StatusUnauthorized, rr.Code)
				require.Error(t, stub.BodyErr)
				assert.Equal(t, 1, clockReads, "handler must take one post-lock clock reading per attempt")
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "INVALID_TOKEN", errResp.ErrorCode)
				if tc.withDPoP {
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `DPoP realm="goiabada"`)
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
				} else {
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `Bearer realm="goiabada", error="invalid_token"`)
				}
				db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				db.AssertExpectations(t)
			})
		}
	})

	t.Run("token expiring between deadlock retry attempts refuses 401 without mutation or phantom audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx1 := new(sql.Tx)
		tx2 := new(sql.Tx)
		expTime := fixedClock().Add(5 * time.Second)
		tok := forgetTestUserToken(owner.Subject, scope, client.ClientIdentifier, client.ID, owner.AuthStateGeneration)
		tok.Claims["exp"] = float64(expTime.Unix())

		var retryErr error
		db.On("RunInTransaction", mock.Anything, mock.AnythingOfType("func(*sql.Tx) error")).
			Run(func(args mock.Arguments) {
				fn := args.Get(1).(func(*sql.Tx) error)
				require.NoError(t, fn(tx1))
				retryErr = fn(tx2)
			}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
			return retryErr
		}).Once()

		var deletedTxs []*sql.Tx
		// Attempt 1 runs before exp and deletes a row, then deadlocks at commit.
		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx1).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx1, owner.ID).Return(owner, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx1, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx1, client.ID).Return(client, nil).Once()
		expectLiveUserTokenOnTx(db, tx1, client, owner, []string{scope}, false)
		db.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, tx1, owner.ID, forgetTestManagementID).
			Run(func(args mock.Arguments) { deletedTxs = append(deletedTxs, args.Get(1).(*sql.Tx)) }).
			Return(true, nil).Once()

		// Attempt 2 acquires locks at expTime (boundary -> expired), so no liveness read or delete runs.
		db.On("AcquireManagePermissionRowForShare", mock.Anything, tx2).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx2, owner.ID).Return(owner, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx2, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx2, client.ID).Return(client, nil).Once()

		attemptTimes := []time.Time{fixedClock(), expTime}
		clockCalls := 0
		steppingClock := func() time.Time {
			t := attemptTimes[clockCalls]
			clockCalls++
			return t
		}

		req := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/"+forgetTestManagementID, forgetTestManagementID, tok, owner.ID, client.ID, false)
		rr := httptest.NewRecorder()
		handleAccountRememberedBrowserDeleteWithClock(db, auditLogger, steppingClock).ServeHTTP(rr, req)

		require.Equal(t, http.StatusUnauthorized, rr.Code)
		require.Error(t, retryErr)
		assert.Equal(t, 2, clockCalls, "each attempt must take exactly one post-lock clock reading")
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "INVALID_TOKEN", errResp.ErrorCode)
		assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `Bearer realm="goiabada", error="invalid_token"`)
		require.Len(t, deletedTxs, 1, "refused retry attempt must not invoke delete")
		assert.Same(t, tx1, deletedTxs[0])
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("commit failure after successful delete emits no response or audit inside tx and returns 500 without success event", func(t *testing.T) {
		t.Parallel()
		for _, forgetAll := range []bool{false, true} {
			name := "single delete"
			if forgetAll {
				name = "bulk delete"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				db := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := new(sql.Tx)
				rr := httptest.NewRecorder()
				var bodyLenInTx int

				stub := datamocks.ExpectRunInTransactionThenFail(db, tx, errors.New("commit outcome unknown"))
				db.On("AcquireManagePermissionRowForShare", mock.Anything, tx).Return(int64(1), nil).Once()
				db.On("GetUserByIDForUpdate", mock.Anything, tx, owner.ID).Return(owner, nil).Once()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
				db.On("GetClientByIDForPolicyShare", mock.Anything, tx, client.ID).Return(client, nil).Once()
				expectLiveUserTokenOnTx(db, tx, client, owner, []string{scope}, false)
				if forgetAll {
					db.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx, owner.ID).
						Run(func(mock.Arguments) {
							bodyLenInTx = rr.Body.Len()
							auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
						}).Return(int64(3), nil).Once()
					req := forgetTestAccountRequest(http.MethodPost, "/api/v1/account/remembered-browsers/forget-all", "", token, owner.ID, client.ID, false)
					handleAccountRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)
				} else {
					db.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, tx, owner.ID, forgetTestManagementID).
						Run(func(mock.Arguments) {
							bodyLenInTx = rr.Body.Len()
							auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
						}).Return(true, nil).Once()
					req := forgetTestAccountRequest(http.MethodDelete, "/api/v1/account/remembered-browsers/"+forgetTestManagementID, forgetTestManagementID, token, owner.ID, client.ID, false)
					handleAccountRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)
				}

				assert.Equal(t, 0, bodyLenInTx, "handler must write no response inside the transaction")
				require.NoError(t, stub.BodyErr, "transaction body succeeded before commit failed")
				require.Equal(t, http.StatusInternalServerError, rr.Code)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				db.AssertExpectations(t)
			})
		}
	})
}

func TestHandleUserRememberedBrowserWrites_ValidationLockOrderAndAudit(t *testing.T) {
	t.Parallel()
	fixedClock := func() time.Time { return time.Date(2026, time.June, 10, 12, 0, 0, 0, time.UTC) }
	supportScope := builtin.AuthServerResourceIdentifier + ":" + builtin.SupportUsersPermissionIdentifier
	manageScopeStr := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	consoleClient := forgetTestLiveClient(10, builtin.AdminConsoleClientIdentifier, true)
	machineClient := forgetTestLiveClient(11, "support-service", false)

	for _, tc := range []struct {
		name string
		id   string
	}{
		{"empty id", ""},
		{"non-numeric id", "abc"},
		{"zero id", "0"},
		{"negative id", "-3"},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			db := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)

			req1 := forgetTestAdminRequest(http.MethodDelete, "/api/v1/admin/users/"+tc.id+"/remembered-browsers/"+forgetTestManagementID, tc.id, forgetTestManagementID, tok, 0, machineClient.ID, false)
			rr1 := httptest.NewRecorder()
			handleUserRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr1, req1)
			require.Equal(t, http.StatusBadRequest, rr1.Code)
			var errResp1 api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr1.Body.Bytes(), &errResp1))
			assert.Equal(t, "VALIDATION_ERROR", errResp1.ErrorCode)
			assert.NotEmpty(t, errResp1.ErrorDescription)

			req2 := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/"+tc.id+"/remembered-browsers/forget-all", tc.id, "", tok, 0, machineClient.ID, false)
			rr2 := httptest.NewRecorder()
			handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr2, req2)
			require.Equal(t, http.StatusBadRequest, rr2.Code)
			var errResp2 api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr2.Body.Bytes(), &errResp2))
			assert.Equal(t, "VALIDATION_ERROR", errResp2.ErrorCode)
			assert.NotEmpty(t, errResp2.ErrorDescription)
		})
	}

	t.Run("user-bound support caller locks admin row then ascending users (target < caller) -> settings -> client -> liveness -> ceiling -> delete", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)

		caller := testRememberedBrowserEligibleUser(90, "sub-support-admin")
		target := testRememberedBrowserEligibleUser(52, "sub-ordinary-target")
		tok := forgetTestUserToken(caller.Subject, supportScope, consoleClient.ClientIdentifier, consoleClient.ID, caller.AuthStateGeneration)

		var lockedUserIDs []int64
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, target.ID).Run(func(args mock.Arguments) {
			lockedUserIDs = append(lockedUserIDs, args.Get(2).(int64))
		}).Return(target, nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, caller.ID).Run(func(args mock.Arguments) {
			lockedUserIDs = append(lockedUserIDs, args.Get(2).(int64))
		}).Return(caller, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, consoleClient.ID).Return(consoleClient, nil).Once()
		expectLiveUserTokenOnTx(db, tx, consoleClient, caller, []string{supportScope}, true)
		expectHoldsNothingOn(db, tx, target.ID)
		db.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, tx, target.ID, forgetTestManagementID).Return(true, nil).Once()

		records := recordLoggedEvents(auditLogger)

		req := forgetTestAdminRequest(http.MethodDelete, "/api/v1/admin/users/52/remembered-browsers/"+forgetTestManagementID, "52", forgetTestManagementID, tok, caller.ID, consoleClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		assertSuccessTrueBody(t, rr)
		assert.Equal(t, []int64{52, 90}, lockedUserIDs, "involved users must be locked in ascending ID order")
		txCalls := callsOn(db, tx)
		require.GreaterOrEqual(t, len(txCalls), 5)
		assert.Equal(t, []string{
			"AcquireManagePermissionRow",
			"GetUserByIDForUpdate",
			"GetUserByIDForUpdate",
			"GetSettingsByIDForShare",
			"GetClientByIDForPolicyShare",
		}, txCalls[:5])

		require.Len(t, *records, 1)
		assert.Equal(t, audit.EventRememberedBrowserForgotten, (*records)[0].event)
		assert.Equal(t, map[string]interface{}{
			"user_id":        target.ID,
			"reason":         audit.RememberedBrowserReasonForgotten,
			"affected_count": int64(1),
			"actor_source":   audit.RememberedBrowserActorSourceAdministrator,
			"logged_in_user": caller.Subject,
		}, (*records)[0].details)
		assertNoSensitiveBrowserKeys(t, (*records)[0].details)
		db.AssertExpectations(t)
	})

	t.Run("full manage user-bound caller targeting self takes AcquireManagePermissionRow, deduplicates user lock, skips ceiling, and emits administrator actor_source", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)

		selfAdmin := testRememberedBrowserEligibleUser(52, "sub-full-admin")
		tok := forgetTestUserToken(selfAdmin.Subject, manageScopeStr, consoleClient.ClientIdentifier, consoleClient.ID, selfAdmin.AuthStateGeneration)

		datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, selfAdmin.ID).Return(selfAdmin, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, consoleClient.ID).Return(consoleClient, nil).Once()
		expectLiveUserTokenOnTx(db, tx, consoleClient, selfAdmin, []string{manageScopeStr}, false)
		db.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx, selfAdmin.ID).Return(int64(2), nil).Once()

		records := recordLoggedEvents(auditLogger)

		req := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/52/remembered-browsers/forget-all", "52", "", tok, selfAdmin.ID, consoleClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		assertSuccessTrueBody(t, rr)
		db.AssertNotCalled(t, "GetUserPermissionsByUserID", mock.Anything, mock.Anything, mock.Anything)
		require.Len(t, *records, 1)
		assert.Equal(t, map[string]interface{}{
			"user_id":        selfAdmin.ID,
			"reason":         audit.RememberedBrowserReasonForgottenAll,
			"affected_count": int64(2),
			"actor_source":   audit.RememberedBrowserActorSourceAdministrator,
			"logged_in_user": selfAdmin.Subject,
		}, (*records)[0].details)
		db.AssertExpectations(t)
	})

	t.Run("machine caller emits client actor_source", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)

		target := testRememberedBrowserEligibleUser(52, "sub-target")
		tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)

		datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, target.ID).Return(target, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, machineClient.ID).Return(machineClient, nil).Once()
		expectLiveMachineTokenOnTx(db, tx, machineClient, []string{supportScope}, true)
		expectHoldsNothingOn(db, tx, target.ID)
		db.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx, target.ID).Return(int64(4), nil).Once()

		records := recordLoggedEvents(auditLogger)

		req := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/52/remembered-browsers/forget-all", "52", "", tok, 0, machineClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		assertSuccessTrueBody(t, rr)
		require.Len(t, *records, 1)
		assert.Equal(t, map[string]interface{}{
			"user_id":        target.ID,
			"reason":         audit.RememberedBrowserReasonForgottenAll,
			"affected_count": int64(4),
			"actor_source":   audit.RememberedBrowserActorSourceClient,
			"logged_in_user": machineClient.ClientIdentifier,
		}, (*records)[0].details)
		db.AssertExpectations(t)
	})
}

func TestHandleUserRememberedBrowserWrites_PerAttemptAuthorityLossCeilingDisappearanceAndRetry(t *testing.T) {
	t.Parallel()
	fixedClock := func() time.Time { return time.Date(2026, time.June, 10, 12, 0, 0, 0, time.UTC) }
	supportScope := builtin.AuthServerResourceIdentifier + ":" + builtin.SupportUsersPermissionIdentifier
	manageScopeStr := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	consoleClient := forgetTestLiveClient(10, builtin.AdminConsoleClientIdentifier, true)
	machineClient := forgetTestLiveClient(11, "support-service", false)
	caller := testRememberedBrowserEligibleUser(90, "sub-caller")
	target := testRememberedBrowserEligibleUser(52, "sub-target")

	t.Run("full manage user caller losing manage under lock refused 401 without mutation or audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)
		tok := forgetTestUserToken(caller.Subject, manageScopeStr, consoleClient.ClientIdentifier, consoleClient.ID, caller.AuthStateGeneration)

		stub := datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, target.ID).Return(target, nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, caller.ID).Return(caller, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, consoleClient.ID).Return(consoleClient, nil).Once()
		// Lost authserver:manage while waiting!
		expectLiveUserTokenOnTx(db, tx, consoleClient, caller, []string{}, false)

		req := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/52/remembered-browsers/forget-all", "52", "", tok, caller.ID, consoleClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		require.Equal(t, http.StatusUnauthorized, rr.Code)
		require.Error(t, stub.BodyErr)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "INVALID_TOKEN", errResp.ErrorCode)
		db.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("machine caller losing support-users permission under lock refused 401 before absent-owner 404", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)
		tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)

		stub := datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
		// Target user is ALSO absent, but lost caller authority must win with 401!
		db.On("GetUserByIDForUpdate", mock.Anything, tx, int64(999)).Return(nil, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, machineClient.ID).Return(machineClient, nil).Once()
		expectLiveMachineTokenOnTx(db, tx, machineClient, []string{}, true)

		req := forgetTestAdminRequest(http.MethodDelete, "/api/v1/admin/users/999/remembered-browsers/not-hex", "999", "not-hex", tok, 0, machineClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		require.Equal(t, http.StatusUnauthorized, rr.Code)
		require.Error(t, stub.BodyErr)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "INVALID_TOKEN", errResp.ErrorCode)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("target ceiling refuses granular caller when target is admin directly, via role, via group, or via group role, even on malformed ID", func(t *testing.T) {
		t.Parallel()
		ceilings := []struct {
			name        string
			expectAdmin func(db *datamocks.Database, tx *sql.Tx)
			wantRoleIDs []int64
		}{
			{
				name: "direct admin permission",
				expectAdmin: func(db *datamocks.Database, tx *sql.Tx) {
					expectUserAdminDirectlyOn(db, tx, target.ID)
				},
			},
			{
				name: "via role",
				expectAdmin: func(db *datamocks.Database, tx *sql.Tx) {
					db.On("GetUserPermissionsByUserID", mock.Anything, tx, target.ID).Return([]record.UserPermission{}, nil).Once()
					db.On("GetUserRolesByUserID", mock.Anything, tx, target.ID).Return([]record.UserRole{{UserID: target.ID, RoleID: heldAdminRoleID}}, nil).Once()
					db.On("GetUserGroupsByUserID", mock.Anything, tx, target.ID).Return([]record.UserGroup{}, nil).Once()
					db.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{heldAdminRoleID}).Return([]record.RolePermission{{RoleID: heldAdminRoleID, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(db, tx)
				},
				wantRoleIDs: []int64{heldAdminRoleID},
			},
			{
				name: "via group",
				expectAdmin: func(db *datamocks.Database, tx *sql.Tx) {
					db.On("GetUserPermissionsByUserID", mock.Anything, tx, target.ID).Return([]record.UserPermission{}, nil).Once()
					db.On("GetUserRolesByUserID", mock.Anything, tx, target.ID).Return([]record.UserRole{}, nil).Once()
					db.On("GetUserGroupsByUserID", mock.Anything, tx, target.ID).Return([]record.UserGroup{{UserID: target.ID, GroupID: heldAdminGroupID}}, nil).Once()
					db.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{heldAdminGroupID}).Return([]record.GroupPermission{{GroupID: heldAdminGroupID, PermissionID: permManage}}, nil).Once()
					db.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{heldAdminGroupID}).Return([]record.GroupRole{}, nil).Once()
					expectAuthServerPermissionsOn(db, tx)
				},
			},
			{
				name: "via group role",
				expectAdmin: func(db *datamocks.Database, tx *sql.Tx) {
					db.On("GetUserPermissionsByUserID", mock.Anything, tx, target.ID).Return([]record.UserPermission{}, nil).Once()
					db.On("GetUserRolesByUserID", mock.Anything, tx, target.ID).Return([]record.UserRole{}, nil).Once()
					db.On("GetUserGroupsByUserID", mock.Anything, tx, target.ID).Return([]record.UserGroup{{UserID: target.ID, GroupID: heldAdminRoleGroupID}}, nil).Once()
					db.On("GetGroupPermissionsByGroupIDs", mock.Anything, tx, []int64{heldAdminRoleGroupID}).Return([]record.GroupPermission{}, nil).Once()
					db.On("GetGroupRolesByGroupIDs", mock.Anything, tx, []int64{heldAdminRoleGroupID}).Return([]record.GroupRole{{GroupID: heldAdminRoleGroupID, RoleID: heldGroupAdminRoleID}}, nil).Once()
					db.On("GetRolePermissionsByRoleIDs", mock.Anything, tx, []int64{heldGroupAdminRoleID}).Return([]record.RolePermission{{RoleID: heldGroupAdminRoleID, PermissionID: permManage}}, nil).Once()
					expectAuthServerPermissionsOn(db, tx)
				},
				wantRoleIDs: []int64{heldGroupAdminRoleID},
			},
		}

		for _, tc := range ceilings {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				db := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := new(sql.Tx)
				tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)

				stub := datamocks.ExpectRunInTransaction(db, tx)
				db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
				db.On("GetUserByIDForUpdate", mock.Anything, tx, target.ID).Return(target, nil).Once()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
				db.On("GetClientByIDForPolicyShare", mock.Anything, tx, machineClient.ID).Return(machineClient, nil).Once()
				expectLiveMachineTokenOnTx(db, tx, machineClient, []string{supportScope}, true)
				tc.expectAdmin(db, tx)
				records := recordLoggedEvents(auditLogger)

				// Malformed managementId must still be refused 403 MANAGE_SCOPE_REQUIRED, not answered 200!
				req := forgetTestAdminRequest(http.MethodDelete, "/api/v1/admin/users/52/remembered-browsers/not-hex", "52", "not-hex", tok, 0, machineClient.ID, false)
				rr := httptest.NewRecorder()
				handleUserRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

				code, desc := decodeErrorEnvelope(t, rr)
				assertManageScopeRequired(t, rr, rr.Code, code, desc)
				require.Error(t, stub.BodyErr)
				db.AssertNotCalled(t, "DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, mock.Anything, mock.Anything, mock.Anything)
				require.Len(t, *records, 1)
				assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
				assert.Equal(t, ceilingTarget, (*records)[0].details["ceiling"])
				assert.Equal(t, targetKindUser, (*records)[0].details["target_kind"])
				assert.Equal(t, target.ID, (*records)[0].details["target_id"])
				assert.Equal(t, target.ID, (*records)[0].details["user_id"])
				if len(tc.wantRoleIDs) > 0 {
					assert.Equal(t, tc.wantRoleIDs, (*records)[0].details["role_ids"])
				}
				db.AssertExpectations(t)
			})
		}
	})

	t.Run("absent target user returns 404 even for malformed management ID", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)
		tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)

		stub := datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, int64(999)).Return(nil, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, machineClient.ID).Return(machineClient, nil).Once()
		expectLiveMachineTokenOnTx(db, tx, machineClient, []string{supportScope}, true)

		req := forgetTestAdminRequest(http.MethodDelete, "/api/v1/admin/users/999/remembered-browsers/not-hex", "999", "not-hex", tok, 0, machineClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		require.Equal(t, http.StatusNotFound, rr.Code)
		require.Error(t, stub.BodyErr)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "NOT_FOUND", errResp.ErrorCode)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("locked target ID mismatch fails closed with 500 without mutation or audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := new(sql.Tx)
		tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, manageScopeStr)

		wrongUser := testRememberedBrowserEligibleUser(99, "sub-wrong")
		stub := datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx, target.ID).Return(wrongUser, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx, machineClient.ID).Return(machineClient, nil).Once()
		expectLiveMachineTokenOnTx(db, tx, machineClient, []string{manageScopeStr}, false)

		req := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/52/remembered-browsers/forget-all", "52", "", tok, 0, machineClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		require.Equal(t, http.StatusInternalServerError, rr.Code)
		require.Error(t, stub.BodyErr)
		db.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("deadlock retry after target becomes administrator refuses 403 and emits no forgotten audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx1 := new(sql.Tx)
		tx2 := new(sql.Tx)
		tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)

		var retryErr error
		db.On("RunInTransaction", mock.Anything, mock.AnythingOfType("func(*sql.Tx) error")).
			Run(func(args mock.Arguments) {
				fn := args.Get(1).(func(*sql.Tx) error)
				// Attempt 1 sees ordinary target and deletes 2 rows, then deadlocks at commit.
				require.NoError(t, fn(tx1))
				// Attempt 2 sees target promoted to administrator and returns ceiling refusal.
				retryErr = fn(tx2)
			}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
			return retryErr
		}).Once()

		// Attempt 1 expectations: ordinary user, deletes 2 rows.
		db.On("AcquireManagePermissionRow", mock.Anything, tx1).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx1, target.ID).Return(target, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx1, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx1, machineClient.ID).Return(machineClient, nil).Once()
		expectLiveMachineTokenOnTx(db, tx1, machineClient, []string{supportScope}, true)
		expectHoldsNothingOn(db, tx1, target.ID)
		db.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx1, target.ID).Return(int64(2), nil).Once()

		// Attempt 2 expectations: target became administrator under lock.
		db.On("AcquireManagePermissionRow", mock.Anything, tx2).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx2, target.ID).Return(target, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx2, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx2, machineClient.ID).Return(machineClient, nil).Once()
		expectLiveMachineTokenOnTx(db, tx2, machineClient, []string{supportScope}, true)
		expectUserAdminDirectlyOn(db, tx2, target.ID)

		records := recordLoggedEvents(auditLogger)

		req := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/52/remembered-browsers/forget-all", "52", "", tok, 0, machineClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)

		code, desc := decodeErrorEnvelope(t, rr)
		assertManageScopeRequired(t, rr, rr.Code, code, desc)
		require.Error(t, retryErr)
		require.Len(t, *records, 1, "only administrator_change_refused must be emitted, never remembered_browser_forgotten")
		assert.Equal(t, audit.EventAdministratorChangeRefused, (*records)[0].event)
		db.AssertExpectations(t)
	})

	t.Run("token expired at or past post-lock clock refuses 401 without mutation or audit", func(t *testing.T) {
		t.Parallel()
		boundaryUnix := float64(fixedClock().Unix())
		for _, tc := range []struct {
			name     string
			exp      any
			setExp   bool
			withDPoP bool
		}{
			{"exp equals post-lock clock (Bearer)", boundaryUnix, true, false},
			{"exp equals post-lock clock (DPoP)", boundaryUnix, true, true},
			{"exp before post-lock clock", boundaryUnix - 1, true, false},
			{"missing exp claim", nil, false, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				db := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := new(sql.Tx)
				tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)
				if tc.setExp {
					tok.Claims["exp"] = tc.exp
				} else {
					delete(tok.Claims, "exp")
				}

				clockReads := 0
				countingClock := func() time.Time {
					clockReads++
					return fixedClock()
				}

				stub := datamocks.ExpectRunInTransaction(db, tx)
				db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
				db.On("GetUserByIDForUpdate", mock.Anything, tx, target.ID).Return(target, nil).Once()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
				db.On("GetClientByIDForPolicyShare", mock.Anything, tx, machineClient.ID).Return(machineClient, nil).Once()

				req := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/52/remembered-browsers/forget-all", "52", "", tok, 0, machineClient.ID, tc.withDPoP)
				rr := httptest.NewRecorder()
				handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, countingClock).ServeHTTP(rr, req)

				require.Equal(t, http.StatusUnauthorized, rr.Code)
				require.Error(t, stub.BodyErr)
				assert.Equal(t, 1, clockReads, "handler must take one post-lock clock reading per attempt")
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "INVALID_TOKEN", errResp.ErrorCode)
				if tc.withDPoP {
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `DPoP realm="goiabada"`)
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `error="invalid_token"`)
				} else {
					assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `Bearer realm="goiabada", error="invalid_token"`)
				}
				db.AssertNotCalled(t, "DeleteRememberedBrowsersByUserID", mock.Anything, mock.Anything, mock.Anything)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				db.AssertExpectations(t)
			})
		}
	})

	t.Run("token expiring between deadlock retry attempts refuses 401 without mutation or phantom audit", func(t *testing.T) {
		t.Parallel()
		db := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx1 := new(sql.Tx)
		tx2 := new(sql.Tx)
		expTime := fixedClock().Add(5 * time.Second)
		tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)
		tok.Claims["exp"] = float64(expTime.Unix())

		var retryErr error
		db.On("RunInTransaction", mock.Anything, mock.AnythingOfType("func(*sql.Tx) error")).
			Run(func(args mock.Arguments) {
				fn := args.Get(1).(func(*sql.Tx) error)
				require.NoError(t, fn(tx1))
				retryErr = fn(tx2)
			}).Return(func(_ context.Context, _ func(*sql.Tx) error) error {
			return retryErr
		}).Once()

		var deletedTxs []*sql.Tx
		// Attempt 1 runs before exp and deletes 2 rows, then deadlocks at commit.
		db.On("AcquireManagePermissionRow", mock.Anything, tx1).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx1, target.ID).Return(target, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx1, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx1, machineClient.ID).Return(machineClient, nil).Once()
		expectLiveMachineTokenOnTx(db, tx1, machineClient, []string{supportScope}, true)
		expectHoldsNothingOn(db, tx1, target.ID)
		db.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx1, target.ID).
			Run(func(args mock.Arguments) { deletedTxs = append(deletedTxs, args.Get(1).(*sql.Tx)) }).
			Return(int64(2), nil).Once()

		// Attempt 2 acquires locks at expTime (boundary -> expired), so no liveness read, ceiling check, or delete runs.
		db.On("AcquireManagePermissionRow", mock.Anything, tx2).Return(int64(1), nil).Once()
		db.On("GetUserByIDForUpdate", mock.Anything, tx2, target.ID).Return(target, nil).Once()
		db.On("GetSettingsByIDForShare", mock.Anything, tx2, int64(1)).Return(forgetTestSettings(), nil).Once()
		db.On("GetClientByIDForPolicyShare", mock.Anything, tx2, machineClient.ID).Return(machineClient, nil).Once()

		attemptTimes := []time.Time{fixedClock(), expTime}
		clockCalls := 0
		steppingClock := func() time.Time {
			t := attemptTimes[clockCalls]
			clockCalls++
			return t
		}

		req := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/52/remembered-browsers/forget-all", "52", "", tok, 0, machineClient.ID, false)
		rr := httptest.NewRecorder()
		handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, steppingClock).ServeHTTP(rr, req)

		require.Equal(t, http.StatusUnauthorized, rr.Code)
		require.Error(t, retryErr)
		assert.Equal(t, 2, clockCalls, "each attempt must take exactly one post-lock clock reading")
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "INVALID_TOKEN", errResp.ErrorCode)
		assert.Contains(t, rr.Header().Get("WWW-Authenticate"), `Bearer realm="goiabada", error="invalid_token"`)
		require.Len(t, deletedTxs, 1, "refused retry attempt must not invoke delete")
		assert.Same(t, tx1, deletedTxs[0])
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		db.AssertExpectations(t)
	})

	t.Run("commit failure after successful delete emits no response or audit inside tx and returns 500 without success event", func(t *testing.T) {
		t.Parallel()
		for _, forgetAll := range []bool{false, true} {
			name := "single delete"
			if forgetAll {
				name = "bulk delete"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				db := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := new(sql.Tx)
				tok := forgetTestMachineToken(machineClient.ClientIdentifier, machineClient.ID, supportScope)
				rr := httptest.NewRecorder()
				var bodyLenInTx int

				stub := datamocks.ExpectRunInTransactionThenFail(db, tx, errors.New("commit outcome unknown"))
				db.On("AcquireManagePermissionRow", mock.Anything, tx).Return(int64(1), nil).Once()
				db.On("GetUserByIDForUpdate", mock.Anything, tx, target.ID).Return(target, nil).Once()
				db.On("GetSettingsByIDForShare", mock.Anything, tx, int64(1)).Return(forgetTestSettings(), nil).Once()
				db.On("GetClientByIDForPolicyShare", mock.Anything, tx, machineClient.ID).Return(machineClient, nil).Once()
				expectLiveMachineTokenOnTx(db, tx, machineClient, []string{supportScope}, true)
				expectHoldsNothingOn(db, tx, target.ID)
				if forgetAll {
					db.On("DeleteRememberedBrowsersByUserID", mock.Anything, tx, target.ID).
						Run(func(mock.Arguments) {
							bodyLenInTx = rr.Body.Len()
							auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
						}).Return(int64(2), nil).Once()
					req := forgetTestAdminRequest(http.MethodPost, "/api/v1/admin/users/52/remembered-browsers/forget-all", "52", "", tok, 0, machineClient.ID, false)
					handleUserRememberedBrowsersForgetAllPostWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)
				} else {
					db.On("DeleteRememberedBrowserByUserIDAndManagementID", mock.Anything, tx, target.ID, forgetTestManagementID).
						Run(func(mock.Arguments) {
							bodyLenInTx = rr.Body.Len()
							auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
						}).Return(true, nil).Once()
					req := forgetTestAdminRequest(http.MethodDelete, "/api/v1/admin/users/52/remembered-browsers/"+forgetTestManagementID, "52", forgetTestManagementID, tok, 0, machineClient.ID, false)
					handleUserRememberedBrowserDeleteWithClock(db, auditLogger, fixedClock).ServeHTTP(rr, req)
				}

				assert.Equal(t, 0, bodyLenInTx, "handler must write no response inside the transaction")
				require.NoError(t, stub.BodyErr, "transaction body succeeded before commit failed")
				require.Equal(t, http.StatusInternalServerError, rr.Code)
				auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
				db.AssertExpectations(t)
			})
		}
	})
}
