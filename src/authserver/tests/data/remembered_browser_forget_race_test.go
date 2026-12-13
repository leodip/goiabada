package datatests

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/handlers/apihandlers"
	"github.com/leodip/goiabada/authserver/internal/issuance"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeDataTestUserToken(settings *record.Settings, client *record.Client, user *record.User, scope string) oauth.JWTToken {
	return oauth.JWTToken{
		Header: map[string]interface{}{"typ": issuance.AccessTokenHeaderType},
		Claims: map[string]interface{}{
			"iss":                   settings.Issuer,
			"sub":                   user.Subject,
			"scope":                 scope,
			"client_id":             client.ClientIdentifier,
			"client_internal_id":    float64(client.ID),
			"auth_time":             float64(time.Now().UTC().Unix()),
			"iat":                   float64(time.Now().UTC().Add(2 * time.Second).Unix()),
			"exp":                   float64(time.Now().UTC().Add(time.Hour).Unix()),
			"jti":                   "data-jti-" + newTestManagementID(),
			"auth_state_generation": float64(user.AuthStateGeneration),
		},
	}
}

func makeDataTestMachineToken(settings *record.Settings, client *record.Client, scope string) oauth.JWTToken {
	return oauth.JWTToken{
		Header: map[string]interface{}{"typ": issuance.AccessTokenHeaderType},
		Claims: map[string]interface{}{
			"iss":                settings.Issuer,
			"sub":                client.ClientIdentifier,
			"scope":              scope,
			"client_id":          client.ClientIdentifier,
			"client_internal_id": float64(client.ID),
			"iat":                float64(time.Now().UTC().Add(2 * time.Second).Unix()),
			"exp":                float64(time.Now().UTC().Add(time.Hour).Unix()),
			"jti":                "data-machine-jti-" + newTestManagementID(),
		},
	}
}

func makeDataTestForgetRequest(ctx context.Context, method, path string, params map[string]string,
	settings *record.Settings, token oauth.JWTToken, actingUserID, clientID int64) *http.Request {
	req := httptest.NewRequestWithContext(ctx, method, path, nil)
	for k, v := range params {
		req.SetPathValue(k, v)
	}
	reqCtx := reqctx.WithSettings(req.Context(), settings)
	reqCtx = reqctx.WithValidatedToken(reqCtx, token)
	if actingUserID > 0 {
		reqCtx = reqctx.WithActingUserID(reqCtx, actingUserID)
	}
	if clientID > 0 {
		reqCtx = reqctx.WithValidatedClientID(reqCtx, clientID)
	}
	return req.WithContext(reqCtx)
}

func enableClientForDataForget(t *testing.T, db data.Database, adminScopesAllowed bool) *record.Client {
	t.Helper()
	ctx := context.Background()
	implicitOn := true
	c := createTestClientOn(t, db)
	c.Enabled = true
	c.IsPublic = false
	c.AuthorizationCodeEnabled = true
	c.ClientCredentialsEnabled = true
	c.ImplicitGrantEnabled = &implicitOn
	require.NoError(t, db.UpdateClient(ctx, nil, c))
	if adminScopesAllowed {
		require.NoError(t, db.SetClientAdministrativeScopesAllowed(ctx, nil, c.ID, true))
	}
	reloaded, err := db.GetClientByID(ctx, nil, c.ID)
	require.NoError(t, err)
	require.NotNil(t, reloaded)
	return reloaded
}

func TestRememberedBrowserForget_SequentialCurrentReads(t *testing.T) {
	ctx := context.Background()
	settings := createRememberedBrowserSettingsOn(t, database, true, 30)
	settings.Issuer = "https://data-test.example.com"
	require.NoError(t, database.UpdateSettings(ctx, nil, settings))

	managePerm := authServerPermissionRowOn(t, database, builtin.ManagePermissionIdentifier)
	supportPerm := authServerPermissionRowOn(t, database, builtin.SupportUsersPermissionIdentifier)
	manageAcctPerm := authServerPermissionRowOn(t, database, builtin.ManageAccountPermissionIdentifier)

	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	supportScope := builtin.AuthServerResourceIdentifier + ":" + builtin.SupportUsersPermissionIdentifier
	manageAcctScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier

	now := time.Date(2026, time.September, 1, 10, 0, 0, 0, time.UTC)

	t.Run("account forget sees revoked manage-account permission and refuses 401", func(t *testing.T) {
		user := createEligibleOTPUserOn(t, database)
		client := enableClientForDataForget(t, database, false)
		up := &record.UserPermission{UserID: user.ID, PermissionID: manageAcctPerm.ID}
		require.NoError(t, database.CreateUserPermission(ctx, nil, up))

		entry, secret := newTestRememberedBrowser(user.ID, now)
		entry.AuthStateGeneration = user.AuthStateGeneration
		entry.OTPConfigGeneration = user.OTPConfigGeneration
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

		tok := makeDataTestUserToken(settings, client, user, manageAcctScope)
		// Revoke permission before the write transaction starts.
		require.NoError(t, database.DeleteUserPermission(ctx, nil, up.ID))

		auditRec := &recoveryAuditRecorder{}
		req := makeDataTestForgetRequest(ctx, http.MethodDelete, "/api/v1/account/remembered-browsers/"+entry.ManagementID,
			map[string]string{"managementId": entry.ManagementID}, settings, tok, user.ID, client.ID)
		rr := httptest.NewRecorder()
		apihandlers.HandleAccountRememberedBrowserDelete(database, auditRec).ServeHTTP(rr, req)

		require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
		assert.Empty(t, auditRec.events)
		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, user.ID)
		require.NoError(t, err)
		assert.Len(t, rows, 1, "refused forget must not delete the row")
	})

	t.Run("admin forget sees target promoted to administrator and refuses 403", func(t *testing.T) {
		target := createEligibleOTPUserOn(t, database)
		client := enableClientForDataForget(t, database, false)
		require.NoError(t, database.CreateClientPermission(ctx, nil, &record.ClientPermission{
			ClientID:     client.ID,
			PermissionID: supportPerm.ID,
		}))

		entry, secret := newTestRememberedBrowser(target.ID, now)
		entry.AuthStateGeneration = target.AuthStateGeneration
		entry.OTPConfigGeneration = target.OTPConfigGeneration
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

		// Promote target to administrator.
		require.NoError(t, database.CreateUserPermission(ctx, nil, &record.UserPermission{
			UserID:       target.ID,
			PermissionID: managePerm.ID,
		}))

		tok := makeDataTestMachineToken(settings, client, supportScope)
		auditRec := &recoveryAuditRecorder{}
		targetIDStr := strconv.FormatInt(target.ID, 10)
		req := makeDataTestForgetRequest(ctx, http.MethodPost, "/api/v1/admin/users/"+targetIDStr+"/remembered-browsers/forget-all",
			map[string]string{"id": targetIDStr}, settings, tok, 0, client.ID)
		rr := httptest.NewRecorder()
		apihandlers.HandleUserRememberedBrowsersForgetAllPost(database, auditRec).ServeHTTP(rr, req)

		require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
		var env struct {
			ErrorCode string `json:"error_code"`
		}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env))
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", env.ErrorCode)
		assert.Equal(t, []string{audit.EventAdministratorChangeRefused}, auditRec.events)
		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, target.ID)
		require.NoError(t, err)
		assert.Len(t, rows, 1, "ceiling-refused forget must leave remembered browser intact")
	})

	t.Run("full manage admin forget succeeds and audits committed removal", func(t *testing.T) {
		adminCaller := createEligibleOTPUserOn(t, database)
		target := createEligibleOTPUserOn(t, database)
		client := enableClientForDataForget(t, database, true)
		require.NoError(t, database.CreateUserPermission(ctx, nil, &record.UserPermission{
			UserID:       adminCaller.ID,
			PermissionID: managePerm.ID,
		}))
		// Target is also an administrator; full manage may forget their browsers.
		require.NoError(t, database.CreateUserPermission(ctx, nil, &record.UserPermission{
			UserID:       target.ID,
			PermissionID: managePerm.ID,
		}))

		entry, secret := newTestRememberedBrowser(target.ID, now)
		entry.AuthStateGeneration = target.AuthStateGeneration
		entry.OTPConfigGeneration = target.OTPConfigGeneration
		require.NoError(t, database.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

		tok := makeDataTestUserToken(settings, client, adminCaller, manageScope)
		auditRec := &recoveryAuditRecorder{}
		targetIDStr := strconv.FormatInt(target.ID, 10)
		req := makeDataTestForgetRequest(ctx, http.MethodDelete, "/api/v1/admin/users/"+targetIDStr+"/remembered-browsers/"+entry.ManagementID,
			map[string]string{"id": targetIDStr, "managementId": entry.ManagementID}, settings, tok, adminCaller.ID, client.ID)
		rr := httptest.NewRecorder()
		apihandlers.HandleUserRememberedBrowserDelete(database, auditRec).ServeHTTP(rr, req)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"success":true}`, rr.Body.String())
		assert.Equal(t, []string{audit.EventRememberedBrowserForgotten}, auditRec.events)
		assert.Equal(t, int64(1), auditRec.details[0]["affected_count"])
		assert.Equal(t, audit.RememberedBrowserReasonForgotten, auditRec.details[0]["reason"])
		assert.Equal(t, audit.RememberedBrowserActorSourceAdministrator, auditRec.details[0]["actor_source"])
		rows, err := database.GetRememberedBrowsersByUserID(ctx, nil, target.ID)
		require.NoError(t, err)
		assert.Empty(t, rows)
	})
}

func TestRememberedBrowserForget_LockWaitsAndCurrentReads(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	runRememberedBrowserForgetLockWaitChecks(t, database, secondDatabase(t))
}

func TestRememberedBrowserForget_LockWaitsAndCurrentReads_RCSI(t *testing.T) {
	f := rcsiDatabase(t)
	runRememberedBrowserForgetLockWaitChecks(t, f.primary, f.secondary)
}

func runRememberedBrowserForgetLockWaitChecks(t *testing.T, db data.Database, other data.Database) {
	ctx := context.Background()
	settings := createRememberedBrowserSettingsOn(t, db, true, 30)
	settings.Issuer = "https://lock-wait.example.com"
	require.NoError(t, db.UpdateSettings(ctx, nil, settings))

	managePerm := authServerPermissionRowOn(t, db, builtin.ManagePermissionIdentifier)
	supportPerm := authServerPermissionRowOn(t, db, builtin.SupportUsersPermissionIdentifier)
	manageAcctPerm := authServerPermissionRowOn(t, db, builtin.ManageAccountPermissionIdentifier)

	manageScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManagePermissionIdentifier
	supportScope := builtin.AuthServerResourceIdentifier + ":" + builtin.SupportUsersPermissionIdentifier
	manageAcctScope := builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier

	now := time.Date(2026, time.September, 1, 10, 0, 0, 0, time.UTC)

	t.Run("admin forget waits behind target promotion under AcquireManagePermissionRow and refuses 403", func(t *testing.T) {
		target := createEligibleOTPUserOn(t, db)
		client := enableClientForDataForget(t, db, false)
		require.NoError(t, db.CreateClientPermission(ctx, nil, &record.ClientPermission{
			ClientID:     client.ID,
			PermissionID: supportPerm.ID,
		}))

		entry, secret := newTestRememberedBrowser(target.ID, now)
		entry.AuthStateGeneration = target.AuthStateGeneration
		entry.OTPConfigGeneration = target.OTPConfigGeneration
		require.NoError(t, db.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		_, err = db.AcquireManagePermissionRow(ctx, holder)
		require.NoError(t, err)
		require.NoError(t, db.CreateUserPermission(ctx, holder, &record.UserPermission{
			UserID:       target.ID,
			PermissionID: managePerm.ID,
		}))

		tok := makeDataTestMachineToken(settings, client, supportScope)
		auditRec := &recoveryAuditRecorder{}
		targetIDStr := strconv.FormatInt(target.ID, 10)
		waiter := goBlocked(t, "admin forget waiting on AcquireManagePermissionRow", holder, func(reached func()) *httptest.ResponseRecorder {
			req := makeDataTestForgetRequest(ctx, http.MethodDelete, "/api/v1/admin/users/"+targetIDStr+"/remembered-browsers/"+entry.ManagementID,
				map[string]string{"id": targetIDStr, "managementId": entry.ManagementID}, settings, tok, 0, client.ID)
			rr := httptest.NewRecorder()
			reached()
			apihandlers.HandleUserRememberedBrowserDelete(other, auditRec).ServeHTTP(rr, req)
			return rr
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		rr := waiter.await(t)
		require.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
		assert.Equal(t, []string{audit.EventAdministratorChangeRefused}, auditRec.events)
		rows, listErr := db.GetRememberedBrowsersByUserID(ctx, nil, target.ID)
		require.NoError(t, listErr)
		assert.Len(t, rows, 1, "target row must survive after concurrent admin promotion")
	})

	t.Run("full manage admin forget waits behind caller authority revocation and refuses 401", func(t *testing.T) {
		caller := createEligibleOTPUserOn(t, db)
		target := createEligibleOTPUserOn(t, db)
		client := enableClientForDataForget(t, db, true)
		callerGrant := &record.UserPermission{UserID: caller.ID, PermissionID: managePerm.ID}
		require.NoError(t, db.CreateUserPermission(ctx, nil, callerGrant))

		entry, secret := newTestRememberedBrowser(target.ID, now)
		entry.AuthStateGeneration = target.AuthStateGeneration
		entry.OTPConfigGeneration = target.OTPConfigGeneration
		require.NoError(t, db.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		_, err = db.AcquireManagePermissionRow(ctx, holder)
		require.NoError(t, err)
		require.NoError(t, db.DeleteUserPermission(ctx, holder, callerGrant.ID))

		tok := makeDataTestUserToken(settings, client, caller, manageScope)
		auditRec := &recoveryAuditRecorder{}
		targetIDStr := strconv.FormatInt(target.ID, 10)
		waiter := goBlocked(t, "full manage forget waiting on caller revocation", holder, func(reached func()) *httptest.ResponseRecorder {
			req := makeDataTestForgetRequest(ctx, http.MethodPost, "/api/v1/admin/users/"+targetIDStr+"/remembered-browsers/forget-all",
				map[string]string{"id": targetIDStr}, settings, tok, caller.ID, client.ID)
			rr := httptest.NewRecorder()
			reached()
			apihandlers.HandleUserRememberedBrowsersForgetAllPost(other, auditRec).ServeHTTP(rr, req)
			return rr
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		rr := waiter.await(t)
		require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
		assert.Empty(t, auditRec.events)
		rows, listErr := db.GetRememberedBrowsersByUserID(ctx, nil, target.ID)
		require.NoError(t, listErr)
		assert.Len(t, rows, 1, "target row must survive when full manage caller lost authority while waiting")
	})

	t.Run("account forget waits behind manage-account revocation under shared admin lock and refuses 401", func(t *testing.T) {
		owner := createEligibleOTPUserOn(t, db)
		client := enableClientForDataForget(t, db, false)
		grant := &record.UserPermission{UserID: owner.ID, PermissionID: manageAcctPerm.ID}
		require.NoError(t, db.CreateUserPermission(ctx, nil, grant))

		entry, secret := newTestRememberedBrowser(owner.ID, now)
		entry.AuthStateGeneration = owner.AuthStateGeneration
		entry.OTPConfigGeneration = owner.OTPConfigGeneration
		require.NoError(t, db.CreateRememberedBrowser(ctx, nil, entry, secret.Digest()))

		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })

		_, err = db.AcquireManagePermissionRow(ctx, holder)
		require.NoError(t, err)
		require.NoError(t, db.DeleteUserPermission(ctx, holder, grant.ID))

		tok := makeDataTestUserToken(settings, client, owner, manageAcctScope)
		auditRec := &recoveryAuditRecorder{}
		waiter := goBlocked(t, "account forget waiting on AcquireManagePermissionRowForShare", holder, func(reached func()) *httptest.ResponseRecorder {
			req := makeDataTestForgetRequest(ctx, http.MethodDelete, "/api/v1/account/remembered-browsers/"+entry.ManagementID,
				map[string]string{"managementId": entry.ManagementID}, settings, tok, owner.ID, client.ID)
			rr := httptest.NewRecorder()
			reached()
			apihandlers.HandleAccountRememberedBrowserDelete(other, auditRec).ServeHTTP(rr, req)
			return rr
		})
		waiter.requireBlocked(t)
		waiter.requireStillWaiting(t)

		require.NoError(t, db.CommitTransaction(ctx, holder))
		rr := waiter.await(t)
		require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
		assert.Empty(t, auditRec.events)
		rows, listErr := db.GetRememberedBrowsersByUserID(ctx, nil, owner.ID)
		require.NoError(t, listErr)
		assert.Len(t, rows, 1, "owner row must survive when manage-account was revoked while waiting")
	})

	t.Run("unrelated account forget writes do not block each other on AcquireManagePermissionRowForShare", func(t *testing.T) {
		ownerA := createEligibleOTPUserOn(t, db)
		ownerB := createEligibleOTPUserOn(t, db)
		client := enableClientForDataForget(t, db, false)
		require.NoError(t, db.CreateUserPermission(ctx, nil, &record.UserPermission{UserID: ownerA.ID, PermissionID: manageAcctPerm.ID}))
		require.NoError(t, db.CreateUserPermission(ctx, nil, &record.UserPermission{UserID: ownerB.ID, PermissionID: manageAcctPerm.ID}))

		entryB, secretB := newTestRememberedBrowser(ownerB.ID, now)
		entryB.AuthStateGeneration = ownerB.AuthStateGeneration
		entryB.OTPConfigGeneration = ownerB.OTPConfigGeneration
		require.NoError(t, db.CreateRememberedBrowser(ctx, nil, entryB, secretB.Digest()))

		// Hold AcquireManagePermissionRowForShare + ownerA's lock on db.
		holder, err := db.BeginTransaction(ctx)
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.RollbackTransaction(context.Background(), holder) })
		_, err = db.AcquireManagePermissionRowForShare(ctx, holder)
		require.NoError(t, err)
		_, err = db.GetUserByIDForUpdate(ctx, holder, ownerA.ID)
		require.NoError(t, err)

		// Unrelated ownerB's account forget must complete without waiting behind ownerA.
		bounded, cancel := context.WithTimeout(ctx, blockedCeiling)
		defer cancel()
		tokB := makeDataTestUserToken(settings, client, ownerB, manageAcctScope)
		auditRec := &recoveryAuditRecorder{}
		reqB := makeDataTestForgetRequest(bounded, http.MethodDelete, "/api/v1/account/remembered-browsers/"+entryB.ManagementID,
			map[string]string{"managementId": entryB.ManagementID}, settings, tokB, ownerB.ID, client.ID)
		rrB := httptest.NewRecorder()
		apihandlers.HandleAccountRememberedBrowserDelete(other, auditRec).ServeHTTP(rrB, reqB)

		require.Equal(t, http.StatusOK, rrB.Code, "unrelated account forget must proceed concurrently: %s", rrB.Body.String())
		assert.Equal(t, []string{audit.EventRememberedBrowserForgotten}, auditRec.events)
		rowsB, listErr := other.GetRememberedBrowsersByUserID(ctx, nil, ownerB.ID)
		require.NoError(t, listErr)
		assert.Empty(t, rowsB)
	})
}
