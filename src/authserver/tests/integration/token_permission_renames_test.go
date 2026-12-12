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
// permission_renames table for read-users and cleans it up on exit. Rather than wait for the wall
// clock to leave renamed_at's second, it moves renamed_at back a second, so the real server issues
// replacement tokens with a strictly later iat at once.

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

	// Control before the rename record exists: user token works on /userinfo, opens the Admin API
	// user search (200 OK under users.find) and introspects active; client token opens the Admin
	// API user search and introspects active.
	adminUsersURL := appConfig.AuthServer.BaseURL + "/api/v1/admin/users/search"

	assertUserinfoAdmits(t, beforeUserToken, user.Subject)
	resp := makeAPIRequest(t, http.MethodGet, adminUsersURL, beforeUserToken, nil)
	var beforeUserSearch api.SearchUsersResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&beforeUserSearch))
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, beforeUserToken))

	resp = makeAPIRequest(t, http.MethodGet, adminUsersURL, beforeClientToken, nil)
	var beforeClientSearch api.SearchUsersResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&beforeClientSearch))
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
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

	// Move renamed_at back a second, so tokens issued from now on have iat > renamedAt without
	// waiting for the wall clock to leave the cutoff second.
	_, err = engine.ExecSQL(ctx, nil, deletePermissionRenameSQL[engine.Dialect],
		syntheticPermID, builtin.ReadUsersPermissionIdentifier, newIdent)
	require.NoError(t, err)
	renamedAt = renamedAt.Add(-time.Second)
	_, err = engine.ExecSQL(ctx, nil, insertPermissionRenameSQL[engine.Dialect],
		syntheticPermID, builtin.ReadUsersPermissionIdentifier, newIdent, renamedAt)
	require.NoError(t, err)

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
	var afterUserSearch api.SearchUsersResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&afterUserSearch))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, afterUserToken))

	resp = makeAPIRequest(t, http.MethodGet, adminUsersURL, afterClientToken, nil)
	var afterClientSearch api.SearchUsersResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&afterClientSearch))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assertActive(t, introspector.introspect(t, afterClientToken))
}
