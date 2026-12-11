package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/data/commondb"
	"github.com/leodip/goiabada/authserver/internal/data/mssqldb"
	"github.com/leodip/goiabada/authserver/internal/data/mysqldb"
	"github.com/leodip/goiabada/authserver/internal/data/postgresdb"
	"github.com/leodip/goiabada/authserver/internal/data/sqlitedb"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An access token carrying a renamed authserver permission stops working once the rename record
// exists with renamed_at at or after the token's whole-second iat, and tokens issued after the
// rename pass (#1126 decision 15).
//
// This test stays serial (not waitInParallel) because it writes a temporary row into the shared
// permission_renames table for read-users and cleans it up on exit; it pauses at most one second
// to cross the whole Unix second of renamed_at so the real server issues replacement tokens with a
// strictly later iat.

var insertPermissionRenameSQL = map[data.Dialect]string{
	data.SQLite:   "INSERT INTO permission_renames (permission_id, old_permission_identifier, new_permission_identifier, renamed_at) VALUES (?, ?, ?, ?)",
	data.MySQL:    "INSERT INTO permission_renames (permission_id, old_permission_identifier, new_permission_identifier, renamed_at) VALUES (?, ?, ?, ?)",
	data.Postgres: "INSERT INTO permission_renames (permission_id, old_permission_identifier, new_permission_identifier, renamed_at) VALUES ($1, $2, $3, $4)",
	data.MSSQL:    "INSERT INTO permission_renames (permission_id, old_permission_identifier, new_permission_identifier, renamed_at) VALUES (@p1, @p2, @p3, @p4)",
}

var deletePermissionRenameSQL = map[data.Dialect]string{
	data.SQLite:   "DELETE FROM permission_renames WHERE permission_id = ? AND old_permission_identifier = ? AND new_permission_identifier = ?",
	data.MySQL:    "DELETE FROM permission_renames WHERE permission_id = ? AND old_permission_identifier = ? AND new_permission_identifier = ?",
	data.Postgres: "DELETE FROM permission_renames WHERE permission_id = $1 AND old_permission_identifier = $2 AND new_permission_identifier = $3",
	data.MSSQL:    "DELETE FROM permission_renames WHERE permission_id = @p1 AND old_permission_identifier = @p2 AND new_permission_identifier = @p3",
}

func commonDBForIntegration(t *testing.T) *commondb.Database {
	t.Helper()
	switch d := database.(type) {
	case *sqlitedb.Database:
		return d.Database
	case *mysqldb.Database:
		return d.Database
	case *postgresdb.Database:
		return d.Database
	case *mssqldb.Database:
		return d.Database
	default:
		t.Fatalf("no engine for database type %T", database)
		return nil
	}
}

func TestAccessToken_RenamedAuthServerPermissionRefusedBeforeCutoffAndAcceptedAfter(t *testing.T) {
	ctx := context.Background()
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })
	introspector := authserverAPI(t)

	readUsersID := authServerPermissionID(t, builtin.ReadUsersPermissionIdentifier)

	// Give a user read-users through the Admin API and mint a user access token.
	password := fake.Password(12)
	user := &record.User{
		Subject:      fake.UUID(),
		Enabled:      true,
		Email:        fake.Email(),
		GivenName:    fake.FirstName(),
		PasswordHash: hashTestPassword(t, password),
	}
	require.NoError(t, database.CreateUser(ctx, nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	saveUserPermissions(t, adminToken, user.ID, []int64{readUsersID}, []int64{})

	userClientSecret := fake.LetterN(32)
	userScope := "openid authserver:read-users"
	httpClient, code := createAuthCode(t, userClientSecret, userScope, authCodeOptions{
		user:                        user,
		userPassword:                password,
		administrativeScopesAllowed: true,
	})
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, code.ClientID) })
	beforeUserResp := redeemCode(t, httpClient, code, userClientSecret)
	beforeUserToken, ok := beforeUserResp["access_token"].(string)
	require.True(t, ok)
	beforeRefreshToken, ok := beforeUserResp["refresh_token"].(string)
	require.True(t, ok)

	// Give a client read-users through the Admin API and mint a client_credentials access token.
	beforeClientToken, ccClient, ccSecret := issueClientCredentialsToken(t, adminToken, "authserver:read-users", []int64{readUsersID})

	// Both tokens from the upgraded server carry the marker claim.
	beforeUserClaims := decodeJWTPayload(t, beforeUserToken)
	beforeClientClaims := decodeJWTPayload(t, beforeClientToken)
	userGen, ok := beforeUserClaims["authserver_permissions_generation"].(float64)
	require.True(t, ok, "user token must carry authserver_permissions_generation as a number")
	assert.InDelta(t, 1.0, userGen, 0)
	clientGen, ok := beforeClientClaims["authserver_permissions_generation"].(float64)
	require.True(t, ok, "client token must carry authserver_permissions_generation as a number")
	assert.InDelta(t, 1.0, clientGen, 0)

	// Control before the rename record exists: user token works on /userinfo, passes liveness on
	// Admin API (reaching 403 INSUFFICIENT_SCOPE, since read-users opens no Admin API route yet)
	// and introspects active; client token passes liveness on Admin API and introspects active.
	adminUsersURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search"

	assertUserinfoAdmits(t, beforeUserToken, user.Subject)
	resp := makeAPIRequest(t, http.MethodGet, adminUsersURL, beforeUserToken, nil)
	var userScopeErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&userScopeErr))
	_ = resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, "INSUFFICIENT_SCOPE", userScopeErr.ErrorCode)
	assertActive(t, introspector.introspect(t, beforeUserToken))

	resp = makeAPIRequest(t, http.MethodGet, adminUsersURL, beforeClientToken, nil)
	var scopeErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&scopeErr))
	_ = resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, "INSUFFICIENT_SCOPE", scopeErr.ErrorCode)
	assertActive(t, introspector.introspect(t, beforeClientToken))

	// Write a rename record for read-users timed at the later of the two tokens' iat seconds.
	userIAT := int64(beforeUserClaims["iat"].(float64))
	clientIAT := int64(beforeClientClaims["iat"].(float64))
	cutoffSec := userIAT
	if clientIAT > cutoffSec {
		cutoffSec = clientIAT
	}
	renamedAt := time.Unix(cutoffSec, 0).UTC()
	const syntheticPermID int64 = 987654321
	const newIdent = "read-users-custom"

	engine := commonDBForIntegration(t)
	_, err := engine.ExecSQL(ctx, nil, insertPermissionRenameSQL[engine.Dialect],
		syntheticPermID, builtin.ReadUsersPermissionIdentifier, newIdent, renamedAt)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = engine.ExecSQL(context.Background(), nil, deletePermissionRenameSQL[engine.Dialect],
			syntheticPermID, builtin.ReadUsersPermissionIdentifier, newIdent)
	})

	// Both pre-cutoff tokens are refused at bearer routes (both API INVALID_TOKEN and /userinfo
	// invalid_token spellings) and answered inactive at introspection.
	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, adminUsersURL, beforeUserToken, nil)
	assertUserinfoRefusesTheToken(t, beforeUserToken)
	assertInactive(t, introspector.introspect(t, beforeUserToken))

	assertAdminAPIRefusesInvalidToken(t, http.MethodGet, adminUsersURL, beforeClientToken, nil)
	assertInactive(t, introspector.introspect(t, beforeClientToken))

	// Cross the whole Unix second of renamedAt so the real server issues tokens with iat > renamedAt.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().UTC().Unix() <= renamedAt.Unix() {
		if time.Now().After(deadline) {
			t.Fatalf("wall clock did not advance past renamed_at (%d) within deadline", renamedAt.Unix())
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Issue new tokens after the rename and assert both are live.
	tokenEndpoint := appConfig.AuthServer.BaseURL + "/auth/token/"
	afterUserResp := postToTokenEndpoint(t, createHTTPClient(t), tokenEndpoint, url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {code.Client.ClientIdentifier},
		"client_secret": {userClientSecret},
		"refresh_token": {beforeRefreshToken},
	})
	afterUserToken, ok := afterUserResp["access_token"].(string)
	require.True(t, ok)
	afterUserClaims := decodeJWTPayload(t, afterUserToken)
	afterUserGen, ok := afterUserClaims["authserver_permissions_generation"].(float64)
	require.True(t, ok, "refreshed user token must carry authserver_permissions_generation as a number")
	assert.InDelta(t, 1.0, afterUserGen, 0)
	assert.Greater(t, int64(afterUserClaims["iat"].(float64)), renamedAt.Unix())

	afterClientResp := postToTokenEndpoint(t, createHTTPClient(t), tokenEndpoint, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {ccClient.ClientIdentifier},
		"client_secret": {ccSecret},
		"scope":         {"authserver:read-users"},
	})
	afterClientToken, ok := afterClientResp["access_token"].(string)
	require.True(t, ok)
	afterClientClaims := decodeJWTPayload(t, afterClientToken)
	afterClientGen, ok := afterClientClaims["authserver_permissions_generation"].(float64)
	require.True(t, ok, "new client token must carry authserver_permissions_generation as a number")
	assert.InDelta(t, 1.0, afterClientGen, 0)
	assert.Greater(t, int64(afterClientClaims["iat"].(float64)), renamedAt.Unix())

	assertUserinfoAdmits(t, afterUserToken, user.Subject)
	resp = makeAPIRequest(t, http.MethodGet, adminUsersURL, afterUserToken, nil)
	var afterUserScopeErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&afterUserScopeErr))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, "INSUFFICIENT_SCOPE", afterUserScopeErr.ErrorCode)
	assertActive(t, introspector.introspect(t, afterUserToken))

	resp = makeAPIRequest(t, http.MethodGet, adminUsersURL, afterClientToken, nil)
	var afterScopeErr api.ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&afterScopeErr))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, "INSUFFICIENT_SCOPE", afterScopeErr.ErrorCode)
	assertActive(t, introspector.introspect(t, afterClientToken))
}
