package integration

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/dpop/dpoptest"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/otp/otptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GET /api/v1/account/export end to end (#782): the real server, its guards in their order, its
// rate limiter and its database. The admin console's own client downloads the signed-in user's
// data, the administrator's download of them byte for byte but for when it was made, once its
// sign-in is within the last 300 seconds and at urn:goiabada:level2_optional or above; an older or
// weaker one gets RFC 9470's step-up challenge, and a prompt=login sign-in with those acr_values
// asks for the password, and the code from a user with an authenticator, keeps the session and its
// other apps, and downloads. Another client is CLIENT_NOT_ALLOWED. Every download is
// exported_own_user_data, and the sixth in an hour is refused.

const accountExportPath = "/api/v1/account/export"

const (
	stepUpErrorDescription = "This endpoint requires a more recent sign-in, or a stronger one."
	stepUpRequirements     = `error="insufficient_user_authentication", ` +
		`error_description="` + stepUpErrorDescription + `", ` +
		`acr_values="urn:goiabada:level2_optional", max_age="300"`
	// stepUpChallenge is the WWW-Authenticate value of every Bearer step-up refusal, written out
	// from RFC 9470 section 3 and #782 decision 1, with the DPoP challenge every 401 carries after
	// the Bearer one.
	stepUpChallenge = `Bearer realm="goiabada", ` + stepUpRequirements + `, ` + dpopChallengeBare
	// stepUpDPoPChallenge is the WWW-Authenticate value of every DPoP step-up refusal (RFC 9449
	// section 7.2, RFC 9470 section 3): bare Bearer first, error parameters on DPoP.
	stepUpDPoPChallenge = `Bearer realm="goiabada", ` + dpopChallengeBare + `, ` + stepUpRequirements
)

// getAccountExport asks for the caller's own export with accessToken and the Accept-Encoding given.
func getAccountExport(t *testing.T, accessToken, acceptEncoding string) exportAnswer {
	t.Helper()
	return getExportAt(t, accessToken, accountExportPath, acceptEncoding)
}

// signInClient is a client a browser signs in through.
type signInClient struct {
	identifier, redirectURI, secret, scope string
}

// consoleSignInClient is the admin console's own client, asking for what the console asks for.
func consoleSignInClient(t *testing.T) signInClient {
	t.Helper()
	console, err := database.GetClientByClientIdentifier(context.Background(), nil, builtin.AdminConsoleClientIdentifier)
	require.NoError(t, err)
	require.NotNil(t, console)
	secret, err := dataCipher.Decrypt(console.ClientSecretEncrypted)
	require.NoError(t, err)
	return signInClient{
		identifier:  builtin.AdminConsoleClientIdentifier,
		redirectURI: appConfig.AdminConsole.BaseURL + "/auth/callback",
		secret:      secret,
		scope:       "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier,
	}
}

// trustedFirstPartySignInClient creates a confidential Trusted First-Party client asking for
// authserver:manage-account, for Tier-2 Account API tests (#1278).
func trustedFirstPartySignInClient(t *testing.T) signInClient {
	t.Helper()
	client, secret, redirectURI := createTrustedFirstPartyClient(t, false)
	return signInClient{
		identifier:  client.ClientIdentifier,
		redirectURI: redirectURI,
		secret:      secret,
		scope:       "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier,
	}
}

// signIn is what one authorization on a browser asked for and was issued.
type signIn struct {
	tokens        map[string]interface{}
	askedPassword bool
	askedCode     bool
}

func (s signIn) accessToken(t *testing.T) string {
	t.Helper()
	token, ok := s.tokens["access_token"].(string)
	require.True(t, ok, "an access token is issued: %v", s.tokens)
	return token
}

// authorizeCodeOn runs one authorization of client on browser up to its authorization code,
// returning the raw code and which prompts the ceremony showed without redeeming it yet.
func authorizeCodeOn(t *testing.T, browser *http.Client, client signInClient, user *record.User, code func() string,
	extra url.Values) (rawCode string, askedPassword, askedCode bool) {

	t.Helper()
	state := fake.LetterN(16)
	params := url.Values{
		"client_id":             {client.identifier},
		"redirect_uri":          {client.redirectURI},
		"response_type":         {"code"},
		"code_challenge_method": {"S256"},
		"code_challenge":        {oauth.GeneratePKCECodeChallenge(testCodeVerifier)},
		"state":                 {state},
		"nonce":                 {fake.LetterN(16)},
		"scope":                 {client.scope},
	}
	for name, values := range extra {
		params[name] = values
	}

	resp := loadPage(t, browser, appConfig.AuthServer.BaseURL+"/auth/authorize?"+params.Encode())
	// Bounded, so a ceremony that started cycling fails the test rather than hanging the suite.
	for step := 0; ; step++ {
		require.Less(t, step, 15, "the sign-in did not reach the client's redirect URI")
		require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, resp.StatusCode,
			"the sign-in stopped at %s", resp.Request.URL.Path)
		location := resp.Header.Get("Location")
		_ = resp.Body.Close()

		if strings.HasPrefix(location, client.redirectURI+"?") {
			redirected, err := url.Parse(location)
			require.NoError(t, err)
			require.Equal(t, state, redirected.Query().Get("state"))
			return redirected.Query().Get("code"), askedPassword, askedCode
		}

		parsed, err := url.Parse(location)
		require.NoError(t, err)
		switch parsed.Path {
		case "/auth/pwd":
			page := loadPage(t, browser, location)
			resp = authenticateWithPassword(t, browser, location, page, user.Email, deletionUserPassword)
			_ = page.Body.Close()
			askedPassword = true
		case "/auth/otp":
			require.NotNil(t, code, "the sign-in asked for a code from a user with no authenticator")
			page := loadPage(t, browser, location)
			resp = authenticateWithOTP(t, browser, location, page, code())
			_ = page.Body.Close()
			askedCode = true
		default:
			resp = loadPage(t, browser, location)
		}
	}
}

// signInOn runs one authorization of client on browser, with the extra parameters given, to its
// tokens. It answers the password page with deletionUserPassword and the code page with code(),
// whichever the ceremony shows, and records which it showed. A browser holding a session may be
// shown neither.
func signInOn(t *testing.T, browser *http.Client, client signInClient, user *record.User, code func() string,
	extra url.Values) signIn {

	t.Helper()
	rawCode, askedPassword, askedCode := authorizeCodeOn(t, browser, client, user, code, extra)
	return signIn{
		askedPassword: askedPassword,
		askedCode:     askedCode,
		tokens: postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {client.identifier},
			"client_secret": {client.secret},
			"code":          {rawCode},
			"redirect_uri":  {client.redirectURI},
			"code_verifier": {testCodeVerifier},
		}),
	}
}

// signInAgain is the sign-in the console sends a refused download through: prompt=login with the
// challenge's acr_values, and no max_age.
var signInAgain = url.Values{"prompt": {"login"}, "acr_values": {"urn:goiabada:level2_optional"}}

// giveAuthenticator sets up an authenticator for the user, as a finished enrolment leaves it, and
// answers its secret.
func giveAuthenticator(t *testing.T, user *record.User) string {
	t.Helper()
	secret := newOTPSecretForTest(t, user.Email)
	user.OTPSecretEncrypted = encryptOTPSecretForTest(t, secret)
	user.OTPEnabled = true
	require.NoError(t, database.UpdateUser(context.Background(), nil, user))
	return secret
}

// theSession is the user's one session.
func theSession(t *testing.T, userID int64) record.UserSession {
	t.Helper()
	sessions, err := database.GetUserSessionsByUserID(context.Background(), nil, userID)
	require.NoError(t, err)
	require.Len(t, sessions, 1, "the user has one session")
	return sessions[0]
}

// ageSignIn moves the user's session's sign-in an hour back, password and all, as if it had been
// made then, and answers the session as it now is.
func ageSignIn(t *testing.T, userID int64) record.UserSession {
	t.Helper()
	session := theSession(t, userID)
	session.AuthTime = session.AuthTime.Add(-time.Hour)
	session.Level1AuthTime = session.Level1AuthTime.Add(-time.Hour)
	require.NoError(t, database.UpdateUserSession(context.Background(), nil, &session))
	return session
}

// authTimeOf is an access token's auth_time claim.
func authTimeOf(t *testing.T, accessToken string) time.Time {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := new(jwt.Parser).ParseUnverified(accessToken, claims)
	require.NoError(t, err)
	seconds, ok := claims["auth_time"].(float64)
	require.True(t, ok, "the token carries auth_time: %v", claims)
	return time.Unix(int64(seconds), 0)
}

// ownExportEvents is the exported_own_user_data rows about the user, oldest first.
func ownExportEvents(t *testing.T, userID int64) []record.AuditLog {
	t.Helper()
	rows, err := database.GetAuditLogsByUserID(context.Background(), nil, userID)
	require.NoError(t, err)
	var events []record.AuditLog
	for _, row := range rows {
		if row.AuditEvent == audit.EventExportedOwnUserData {
			events = append(events, row)
		}
	}
	return events
}

// assertOwnExportEvents waits for the user's exported_own_user_data rows to number n, then checks
// for a moment that no more arrive.
func assertOwnExportEvents(t *testing.T, userID int64, n int) []record.AuditLog {
	t.Helper()
	var events []record.AuditLog
	require.Eventually(t, func() bool {
		events = ownExportEvents(t, userID)
		return len(events) >= n
	}, afterResponseWait, 100*time.Millisecond, "%d exported_own_user_data about the user", n)
	time.Sleep(200 * time.Millisecond)
	events = ownExportEvents(t, userID)
	require.Len(t, events, n, "exported_own_user_data is written once for each download, and never for a refusal")
	return events
}

// assertStepUpRefusal holds an answer to RFC 9470's step-up refusal.
func assertStepUpRefusal(t *testing.T, answer exportAnswer) {
	t.Helper()
	require.Equal(t, http.StatusUnauthorized, answer.status, "%s", answer.raw)
	assert.Equal(t, stepUpChallenge, answer.header.Get("WWW-Authenticate"))
	assert.JSONEq(t, `{"error_code":"INSUFFICIENT_USER_AUTHENTICATION","error_description":"`+stepUpErrorDescription+`"}`,
		string(answer.raw))
	assert.Empty(t, answer.header.Get("Content-Disposition"))
}

// tokenClaims returns the unverified claims map of a signed JWT for assertion in integration tests.
func tokenClaims(t *testing.T, rawJWT string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := new(jwt.Parser).ParseUnverified(rawJWT, claims)
	require.NoError(t, err)
	return claims
}

// comparableExport is a document without exportedAt and without the audit entries the downloads
// themselves wrote, the two places two downloads of one user made one after the other differ.
func comparableExport(t *testing.T, document []byte) string {
	t.Helper()
	var parts map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(document, &parts))
	require.Contains(t, parts, "exportedAt")
	delete(parts, "exportedAt")
	var events []map[string]any
	require.NoError(t, json.Unmarshal(parts["auditEvents"], &events))
	kept := []map[string]any{}
	for _, event := range events {
		if name := event["auditEvent"]; name != audit.EventExportedUserData && name != audit.EventExportedOwnUserData {
			kept = append(kept, event)
		}
	}
	var err error
	parts["auditEvents"], err = json.Marshal(kept)
	require.NoError(t, err)
	out, err := json.Marshal(parts)
	require.NoError(t, err)
	return string(out)
}

// A console token from a fresh sign-in downloads the user's own document as the administrator's
// download answers it: the same headers, the attachment name, no-store, gzip when asked for, and the
// same document but for exportedAt and the downloads' own audit entries. An administrator's change
// to the account is marked as an administrator's without naming them. One exported_own_user_data
// is written, naming the user as the user and as who asked.
func TestAPIAccountExport_AFreshSignInDownloadsTheUsersOwnDocument(t *testing.T) {
	requireDatabaseAuditLogs(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
	})
	adminToken, _ := createAdminClientWithToken(t)
	administratorToken, administrator := createUserAccessTokenWithScope(t, "openid authserver:manage-users authserver:manage-settings")
	user := consoleSignInUser(t, "en")
	otpSecret := giveAuthenticator(t, user)
	foreignUser, _ := newExportedUser(t)
	ctx := context.Background()
	suffix := strings.ToLower(fake.LetterN(8))
	resource := createTestResource(t, "own-export-res-"+suffix, "Own export resource")
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, resource.ID) })
	directPerm := createTestPermission(t, resource.ID, "own-direct-"+suffix, "Direct role permission")
	groupPerm := createTestPermission(t, resource.ID, "own-group-"+suffix, "Group role permission")
	directRole := &record.Role{
		RoleIdentifier: "own-direct-role-" + suffix, Description: "Direct role",
		IncludeInIDToken: true, IncludeInAccessToken: true,
	}
	require.NoError(t, database.CreateRole(ctx, nil, directRole))
	t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, directRole.ID) })
	require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{
		RoleID: directRole.ID, PermissionID: directPerm.ID,
	}))
	require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID, RoleID: directRole.ID}))
	groupRole := &record.Role{
		RoleIdentifier: "own-group-role-" + suffix, Description: "Group role",
		IncludeInIDToken: true, IncludeInAccessToken: true,
	}
	require.NoError(t, database.CreateRole(ctx, nil, groupRole))
	t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, groupRole.ID) })
	require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{
		RoleID: groupRole.ID, PermissionID: groupPerm.ID,
	}))
	group := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
	require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: groupRole.ID}))
	require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{UserID: user.ID, GroupID: group.ID}))
	signedIn := signInOn(t, createHTTPClient(t), trustedFirstPartySignInClient(t), user, func() string { return otptest.Code(t, otpSecret, time.Now()) }, nil)
	require.True(t, signedIn.askedPassword)
	require.True(t, signedIn.askedCode)

	// Seed three active remembered browsers with creation times out of insertion order and a tie
	// (ownRow1 and ownRow3), plus expired, invalidated, foreign and deleted rows (#1170 decisions
	// 6 and 13).
	// Insertion (ascending numeric ID) order: ownRow1, ownRow2, ownRow3.
	// Management API (created_at DESC, id DESC) order: ownRow2 (3h), ownRow3 (2h, higher ID), ownRow1 (2h, lower ID).
	baseTime := time.Now().UTC().Truncate(time.Second).Add(-8 * time.Hour)
	ownRow1 := seedRememberedBrowserEntry(t, user, "OwnRowOneTieLow", "Linux",
		baseTime.Add(2*time.Hour), baseTime.Add(2*time.Hour).Add(20*24*time.Hour),
		sql.NullTime{}, user.AuthStateGeneration, user.Level2Generation)
	ownRow2 := seedRememberedBrowserEntry(t, user, "OwnRowTwoNewest", "macOS",
		baseTime.Add(3*time.Hour), baseTime.Add(3*time.Hour).Add(25*24*time.Hour),
		sql.NullTime{Time: baseTime.Add(210 * time.Minute), Valid: true},
		user.AuthStateGeneration, user.Level2Generation)
	ownRow3 := seedRememberedBrowserEntry(t, user, "OwnRowThreeTieHigh", "Android",
		baseTime.Add(2*time.Hour), baseTime.Add(2*time.Hour).Add(22*24*time.Hour),
		sql.NullTime{}, user.AuthStateGeneration, user.Level2Generation)
	require.Less(t, ownRow1.ID, ownRow2.ID)
	require.Less(t, ownRow2.ID, ownRow3.ID)

	seedRememberedBrowserEntry(t, user, "OwnExpired", "Linux",
		baseTime, time.Now().UTC().Add(-time.Minute), sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation)
	seedRememberedBrowserEntry(t, user, "OwnStaleGen", "Windows",
		baseTime.Add(time.Hour), baseTime.Add(10*24*time.Hour), sql.NullTime{},
		user.AuthStateGeneration+1, user.Level2Generation)
	seedRememberedBrowserEntry(t, foreignUser, "OwnForeign", "iOS",
		baseTime.Add(time.Hour), baseTime.Add(10*24*time.Hour), sql.NullTime{},
		foreignUser.AuthStateGeneration, foreignUser.Level2Generation)
	ownDeleted := seedRememberedBrowserEntry(t, user, "OwnDeleted", "macOS",
		baseTime.Add(time.Hour), baseTime.Add(10*24*time.Hour), sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation)
	ownDeletedOK, err := database.DeleteRememberedBrowserByUserIDAndManagementID(ctx, nil, user.ID, ownDeleted.ManagementID)
	require.NoError(t, err)
	require.True(t, ownDeletedOK)

	const ownInitiatingUserIDSentinel = int64(876543219)
	ownReplacementAudit := &record.AuditLog{
		AuditEvent: audit.EventRememberedBrowserForgotten,
		RequestID:  "own-export-rb-replace-" + fake.LetterN(8),
		Details: fmt.Sprintf(
			`{"actor_source":"sign_in","affected_count":1,"client_id":100,"initiating_user_id":%d,"reason":"replaced","user_id":%d}`,
			ownInitiatingUserIDSentinel, user.ID,
		),
		UserID: sql.NullInt64{Int64: user.ID, Valid: true},
	}
	require.NoError(t, database.CreateAuditLog(ctx, nil, ownReplacementAudit))

	byAdministrator := enableUser(t, administratorToken, user.ID)
	// The sign-in's own rows are in before either download, so the two list the same ones.
	require.Eventually(t, func() bool {
		rows, err := database.GetAuditLogsByUserID(context.Background(), nil, user.ID)
		require.NoError(t, err)
		for _, row := range rows {
			if row.AuditEvent == audit.EventTokenIssuedAuthorizationCodeResponse {
				return true
			}
		}
		return false
	}, afterResponseWait, 100*time.Millisecond, "the sign-in's token issuance is recorded")
	before := time.Now().UTC()

	answer := getAccountExport(t, signedIn.accessToken(t), "gzip")
	after := time.Now().UTC()

	require.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)
	assert.Equal(t, "application/json", answer.header.Get("Content-Type"))
	assert.Equal(t, "gzip", answer.header.Get("Content-Encoding"))
	assert.Equal(t, "no-store", answer.header.Get("Cache-Control"), "the download is never cached")
	assert.Contains(t, answer.header.Values("Vary"), "Accept-Encoding")
	assert.Equal(t, strconv.Itoa(len(answer.raw)), answer.header.Get("Content-Length"))
	var document struct {
		ExportedAt  time.Time                         `json:"exportedAt"`
		Identifiers struct{ ID int64 }                `json:"identifiers"`
		User        struct{ Email, GivenName string } `json:"user"`
		Roles       json.RawMessage                   `json:"roles"`
		Groups      []struct {
			Roles json.RawMessage `json:"roles"`
		} `json:"groups"`
		RememberedBrowsers json.RawMessage   `json:"rememberedBrowsers"`
		AuditEvents        []json.RawMessage `json:"auditEvents"`
	}
	require.NoError(t, json.Unmarshal(answer.document(t), &document))
	assert.WithinRange(t, document.ExportedAt, before.Add(-time.Minute), after.Add(time.Minute))
	assert.Equal(t, user.ID, document.Identifiers.ID)
	assert.Equal(t, user.Email, document.User.Email)
	assert.Equal(t, "Dana", document.User.GivenName)
	resourceJSON := fmt.Sprintf(`{"id": %d, "resourceIdentifier": %q, "description": "Own export resource", "isSystemLevelResource": false}`,
		resource.ID, resource.ResourceIdentifier)
	assert.JSONEq(t, fmt.Sprintf(`[{"roleIdentifier": %q, "description": "Direct role", "permissions": [{"id": %d, "permissionIdentifier": %q, "description": "Direct role permission", "resourceId": %d, "resource": %s}]}]`,
		directRole.RoleIdentifier, directPerm.ID, directPerm.PermissionIdentifier, resource.ID, resourceJSON), string(document.Roles))
	require.Len(t, document.Groups, 1)
	assert.JSONEq(t, fmt.Sprintf(`[{"roleIdentifier": %q, "description": "Group role", "permissions": [{"id": %d, "permissionIdentifier": %q, "description": "Group role permission", "resourceId": %d, "resource": %s}]}]`,
		groupRole.RoleIdentifier, groupPerm.ID, groupPerm.PermissionIdentifier, resource.ID, resourceJSON), string(document.Groups[0].Roles))
	assert.Equal(t, fmt.Sprintf(`attachment; filename="user-%d-%s.json"`, user.ID, document.ExportedAt.UTC().Format("2006-01-02")),
		answer.header.Get("Content-Disposition"))

	// Independently expected 5-field remembered browsers in ascending numeric row ID order.
	var exportedBrowsers []map[string]any
	require.NoError(t, json.Unmarshal(document.RememberedBrowsers, &exportedBrowsers))
	require.Len(t, exportedBrowsers, 3)
	for _, item := range exportedBrowsers {
		assertExactExportedRememberedBrowserKeys(t, item)
	}
	assert.JSONEq(t, fmt.Sprintf(`[
		{"browserName": "OwnRowOneTieLow", "browserOS": "Linux", "createdAt": %s, "lastUsedAt": null, "expiresAt": %s},
		{"browserName": "OwnRowTwoNewest", "browserOS": "macOS", "createdAt": %s, "lastUsedAt": %s, "expiresAt": %s},
		{"browserName": "OwnRowThreeTieHigh", "browserOS": "Android", "createdAt": %s, "lastUsedAt": null, "expiresAt": %s}
	]`,
		jsonInstant(baseTime.Add(2*time.Hour)), jsonInstant(baseTime.Add(2*time.Hour).Add(20*24*time.Hour)),
		jsonInstant(baseTime.Add(3*time.Hour)), jsonInstant(baseTime.Add(210*time.Minute)), jsonInstant(baseTime.Add(3*time.Hour).Add(25*24*time.Hour)),
		jsonInstant(baseTime.Add(2*time.Hour)), jsonInstant(baseTime.Add(2*time.Hour).Add(22*24*time.Hour)),
	), string(document.RememberedBrowsers))

	// Verify the Account management list endpoint returns the same three active entries in 6-field
	// newest-first then highest-ID order: ownRow2, ownRow3, ownRow1.
	acctMgmtResp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/api/v1/account/remembered-browsers", signedIn.accessToken(t), nil)
	defer func() { _ = acctMgmtResp.Body.Close() }()
	require.Equal(t, http.StatusOK, acctMgmtResp.StatusCode)
	acctMgmtItems := decodeRememberedBrowsersWire(t, acctMgmtResp)
	require.Len(t, acctMgmtItems, 3)
	for _, item := range acctMgmtItems {
		assertExactRememberedBrowserKeys(t, item)
	}
	assert.Equal(t, []any{"OwnRowTwoNewest", "OwnRowThreeTieHigh", "OwnRowOneTieLow"},
		[]any{acctMgmtItems[0]["browserName"], acctMgmtItems[1]["browserName"], acctMgmtItems[2]["browserName"]})
	assert.Equal(t, []any{ownRow2.ManagementID, ownRow3.ManagementID, ownRow1.ManagementID},
		[]any{acctMgmtItems[0]["managementId"], acctMgmtItems[1]["managementId"], acctMgmtItems[2]["managementId"]})

	var marked []json.RawMessage
	var replacementFound bool
	for _, raw := range document.AuditEvents {
		var entry struct {
			ID        int64  `json:"id"`
			RequestID string `json:"requestId"`
			Details   string `json:"details"`
		}
		require.NoError(t, json.Unmarshal(raw, &entry))
		if entry.ID == byAdministrator.ID {
			marked = append(marked, raw)
		}
		if entry.RequestID == ownReplacementAudit.RequestID {
			replacementFound = true
			var details map[string]any
			require.NoError(t, json.Unmarshal([]byte(entry.Details), &details))
			gotKeys := make([]string, 0, len(details))
			for k := range details {
				gotKeys = append(gotKeys, k)
			}
			assert.ElementsMatch(t, []string{"actor_source", "affected_count", "client_id", "reason", "user_id"}, gotKeys)
		}
	}
	require.True(t, replacementFound, "replacement audit event must appear with initiating_user_id stripped")
	require.Len(t, marked, 1, "the administrator's change is in the user's copy")
	assert.JSONEq(t, expectedAuditEvent(byAdministrator, fmt.Sprintf(`{"user_id":%d}`, user.ID), fmt.Sprint(user.ID), "null", true),
		string(marked[0]))
	ownDocText := string(answer.document(t))
	for _, forbidden := range []string{
		administrator.Subject,
		"managementId",
		ownRow1.ManagementID,
		ownRow2.ManagementID,
		ownRow3.ManagementID,
		"OwnExpired",
		"OwnStaleGen",
		"OwnForeign",
		"OwnDeleted",
		"initiating_user_id",
		fmt.Sprint(ownInitiatingUserIDSentinel),
	} {
		assert.NotContains(t, ownDocText, forbidden)
	}

	events := assertOwnExportEvents(t, user.ID, 1)
	assert.Equal(t, "exported_own_user_data", events[0].AuditEvent, "the stored event name")
	assert.Equal(t, sql.NullInt64{Int64: user.ID, Valid: true}, events[0].UserID)
	assert.Equal(t, sql.NullInt64{Int64: user.ID, Valid: true}, events[0].LoggedInUserID)
	assert.JSONEq(t, fmt.Sprintf(`{"user_id": %d, "logged_in_user": %q}`, user.ID, user.Subject), events[0].Details)
	assert.Empty(t, exportEvents(t, user.ID), "the user's own download is not exported_user_data")

	adminAnswer := getUserExport(t, adminToken, user.ID, "gzip")
	require.Equal(t, http.StatusOK, adminAnswer.status, "%s", adminAnswer.raw)
	for _, name := range []string{"Content-Type", "Content-Encoding", "Cache-Control", "Vary"} {
		assert.Equal(t, adminAnswer.header.Values(name), answer.header.Values(name), name)
	}
	assert.JSONEq(t, comparableExport(t, adminAnswer.document(t)), comparableExport(t, answer.document(t)),
		"the user's copy is the administrator's download of them")
}

// Another client's token carrying authserver:manage-account is CLIENT_NOT_ALLOWED, with the
// insufficient_scope challenge, even from a fresh sign-in. It writes no audit row and spends none of
// the tier: six refusals leave the console's download free.
func TestAPIAccountExport_AnotherClientsTokenIsRefused(t *testing.T) {
	requireDatabaseAuditLogs(t)
	accessToken, user := getUserAccessTokenWithAccountScope(t)
	givePassword(t, user, deletionUserPassword)

	for i := 0; i < 6; i++ {
		answer := getAccountExport(t, accessToken, "")
		require.Equal(t, http.StatusForbidden, answer.status, "%s", answer.raw)
		assert.Equal(t, `Bearer realm="goiabada", error="insufficient_scope", error_description="This endpoint accepts only access tokens issued to a trusted first-party client."`,
			answer.header.Get("WWW-Authenticate"))
		assertExportErrorCode(t, answer, "CLIENT_NOT_ALLOWED")
	}

	tfp := signInOn(t, createHTTPClient(t), trustedFirstPartySignInClient(t), user, nil, nil)
	answer := getAccountExport(t, tfp.accessToken(t), "")
	require.Equal(t, http.StatusOK, answer.status, "the refusals spent none of the user's downloads: %s", answer.raw)
	assertOwnExportEvents(t, user.ID, 1)
}

// An old sign-in is refused with RFC 9470's challenge: the session's sign-in is moved an hour back,
// and a Trusted First-Party token is taken through the session without a password. The refusals write no audit
// row and spend none of the tier. A prompt=login sign-in with the challenge's acr_values then asks
// for the password, and the code of a user with an authenticator, and its token downloads, five
// times.
func TestAPIAccountExport_AnOldSignInSignsInAgainWithTheCode(t *testing.T) {
	requireDatabaseAuditLogs(t)
	user := consoleSignInUser(t, "en")
	secret := giveAuthenticator(t, user)
	browser := createHTTPClient(t)
	tfp := trustedFirstPartySignInClient(t)
	first := signInOn(t, browser, tfp, user, func() string { return otptest.PreviousStepCode(t, secret) }, nil)
	require.True(t, first.askedPassword && first.askedCode, "a sign-in at a level2_optional client asks for the code of a user with one")
	ageSignIn(t, user.ID)

	old := signInOn(t, browser, tfp, user, nil, nil)
	require.False(t, old.askedPassword || old.askedCode, "the session signs the client in again with nothing asked")
	assert.WithinDuration(t, time.Now().Add(-time.Hour), authTimeOf(t, old.accessToken(t)), time.Minute,
		"the token carries the session's sign-in time")
	for i := 0; i < 6; i++ {
		assertStepUpRefusal(t, getAccountExport(t, old.accessToken(t), "gzip"))
	}

	again := signInOn(t, browser, tfp, user, func() string { return otptest.Code(t, secret, time.Now()) }, signInAgain)
	assert.True(t, again.askedPassword, "prompt=login asks for the password")
	assert.True(t, again.askedCode, "acr_values=urn:goiabada:level2_optional asks for the code of a user with an authenticator")
	assert.WithinDuration(t, time.Now(), authTimeOf(t, again.accessToken(t)), time.Minute)
	for i := 0; i < 5; i++ {
		answer := getAccountExport(t, again.accessToken(t), "")
		require.Equal(t, http.StatusOK, answer.status, "download %d: the refusals spent none of the tier: %s", i+1, answer.raw)
	}
	assertOwnExportEvents(t, user.ID, 5)
}

// A Trusted First-Party client's prompt=login sign-in keeps the user's other apps signed in.
func TestAPIAccountExport_SigningInAgainKeepsTheOtherAppsSignedIn(t *testing.T) {
	waitInParallel(t)
	adminToken, _ := createAdminClientWithToken(t)
	receiver := newLogoutReceiver(t)
	otherClient := backchannelClient(t, adminToken, receiver.uri())
	otherRedirect := &record.RedirectURI{ClientID: otherClient.ID, URI: "https://other-app.example.com/callback"}
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil, otherRedirect))
	otherSecret, err := dataCipher.Decrypt(otherClient.ClientSecretEncrypted)
	require.NoError(t, err)
	other := signInClient{identifier: otherClient.ClientIdentifier, redirectURI: otherRedirect.URI, secret: otherSecret,
		scope: "openid profile"}

	user := consoleSignInUser(t, "en")
	browser := createHTTPClient(t)
	tfp := trustedFirstPartySignInClient(t)
	signInOn(t, browser, tfp, user, nil, nil)
	otherSignIn := signInOn(t, browser, other, user, nil, nil)
	require.False(t, otherSignIn.askedPassword, "the other app signs in through the session")
	otherRefresh, ok := otherSignIn.tokens["refresh_token"].(string)
	require.True(t, ok, "the other app holds a refresh token: %v", otherSignIn.tokens)
	otherAccess := otherSignIn.accessToken(t)
	before := ageSignIn(t, user.ID)

	old := signInOn(t, browser, tfp, user, nil, nil)
	assertStepUpRefusal(t, getAccountExport(t, old.accessToken(t), ""))
	again := signInOn(t, browser, tfp, user, nil, signInAgain)
	require.True(t, again.askedPassword)
	require.Equal(t, http.StatusOK, getAccountExport(t, again.accessToken(t), "").status)

	after := theSession(t, user.ID)
	assert.Equal(t, before.ID, after.ID, "the session row is kept")
	assert.Equal(t, before.SessionIdentifier, after.SessionIdentifier)
	assert.WithinDuration(t, time.Now(), after.AuthTime, time.Minute, "the session's sign-in time is now")

	refreshed := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {other.identifier},
		"client_secret": {other.secret},
		"refresh_token": {otherRefresh},
	})
	assert.NotEmpty(t, refreshed["access_token"], "the other app's session-bound refresh token still works: %v", refreshed)
	resp := makeAPIRequest(t, http.MethodGet, appConfig.AuthServer.BaseURL+"/userinfo", otherAccess, nil)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the other app's access token is still accepted")
	assert.Never(t, func() bool { return len(receiver.received()) > 0 }, 2*time.Second, 100*time.Millisecond,
		"no back-channel logout is sent to the other app")
}

// With a Trusted First-Party client set to urn:goiabada:level1, a fresh sign-in of a user with an
// authenticator asks for the password alone, and its token is refused: the download asks for the
// code whatever level the client is set to. The acr_values sign-in then asks for the code, and
// its token downloads.
func TestAPIAccountExport_AConsoleAtLevel1StillAsksForTheCode(t *testing.T) {
	ctx := context.Background()
	tfpClient, secretVal, redirectURI := createTrustedFirstPartyClient(t, false)
	tfpClient.DefaultACRLevel = record.ACRLevel1
	require.NoError(t, database.UpdateClient(ctx, nil, tfpClient))
	tfp := signInClient{
		identifier:  tfpClient.ClientIdentifier,
		redirectURI: redirectURI,
		secret:      secretVal,
		scope:       "openid " + builtin.AuthServerResourceIdentifier + ":" + builtin.ManageAccountPermissionIdentifier,
	}

	user := consoleSignInUser(t, "en")
	secret := giveAuthenticator(t, user)
	browser := createHTTPClient(t)
	weak := signInOn(t, browser, tfp, user, nil, nil)
	require.True(t, weak.askedPassword)
	require.False(t, weak.askedCode, "a level 1 client asks for the password alone")
	assert.Equal(t, "urn:goiabada:level1", claimString(t, weak.accessToken(t), "acr"))
	assertStepUpRefusal(t, getAccountExport(t, weak.accessToken(t), ""))

	again := signInOn(t, browser, tfp, user, func() string { return otptest.Code(t, secret, time.Now()) }, signInAgain)
	assert.True(t, again.askedPassword)
	assert.True(t, again.askedCode, "acr_values raises the client's level, so the code is asked for")
	assert.Equal(t, "urn:goiabada:level2_optional", claimString(t, again.accessToken(t), "acr"))
	assert.Equal(t, http.StatusOK, getAccountExport(t, again.accessToken(t), "").status)
}

// A refreshed Trusted First-Party token keeps its sign-in's age: the token refreshed from an old
// sign-in's is still refused.
func TestAPIAccountExport_ARefreshedTokenKeepsItsSignInsAge(t *testing.T) {
	user := consoleSignInUser(t, "en")
	browser := createHTTPClient(t)
	tfp := trustedFirstPartySignInClient(t)
	signInOn(t, browser, tfp, user, nil, nil)
	ageSignIn(t, user.ID)
	old := signInOn(t, browser, tfp, user, nil, nil)
	refreshToken, ok := old.tokens["refresh_token"].(string)
	require.True(t, ok, "the client holds a refresh token: %v", old.tokens)

	refreshed := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {tfp.identifier},
		"client_secret": {tfp.secret},
		"refresh_token": {refreshToken},
	})
	accessToken, ok := refreshed["access_token"].(string)
	require.True(t, ok, "the refresh is answered: %v", refreshed)
	assert.Equal(t, authTimeOf(t, old.accessToken(t)), authTimeOf(t, accessToken), "a refresh keeps the sign-in's auth_time")

	assertStepUpRefusal(t, getAccountExport(t, accessToken, ""))
}

// Five downloads an hour for each user: the sixth is refused with the Account API's 429 and the
// hour as Retry-After, and is not recorded as a download.
func TestAPIAccountExport_TheSixthDownloadInAnHourIsRefused(t *testing.T) {
	requireDatabaseAuditLogs(t)
	user := consoleSignInUser(t, "en")
	accessToken := signInOn(t, createHTTPClient(t), trustedFirstPartySignInClient(t), user, nil, nil).accessToken(t)

	for i := 0; i < 5; i++ {
		answer := getAccountExport(t, accessToken, "")
		require.Equal(t, http.StatusOK, answer.status, "download %d: %s", i+1, answer.raw)
	}
	answer := getAccountExport(t, accessToken, "")

	require.Equal(t, http.StatusTooManyRequests, answer.status, "%s", answer.raw)
	assert.Equal(t, "3600", answer.header.Get("Retry-After"))
	var refusal api.ErrorResponse
	require.NoError(t, json.Unmarshal(answer.raw, &refusal))
	assert.Equal(t, "TOO_MANY_REQUESTS", refusal.ErrorCode)
	assertOwnExportEvents(t, user.ID, 5)
}

// Grant continuity and wire checks for remembered_browser (#1171 decisions 1 and 2):
//   - Seed the original authorization code's methods ("pwd remembered_browser"), level
//     (urn:goiabada:level2_optional) and fresh password time before exchange so the real signer and
//     refresh flow produce the tokens.
//   - Verify immediate refusal on both Bearer and proof-bound DPoP requests, with exact
//     WWW-Authenticate and JSON wire bodies, no audit event and no export rate-limit spend.
//   - Perform a separate real prompt=login OTP grant for the same user on the same still-live
//     session, and verify the explicit download succeeds.
//   - Refresh the original marked grant afterwards and verify it retains the original acr, amr and
//     auth_time and is still challenged.
func TestAPIAccountExport_RememberedBrowserGrantChallengedEvenWhenFreshAndAfterRefresh(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()
	user := consoleSignInUser(t, "en")
	secret := giveAuthenticator(t, user)
	browser := createHTTPClient(t)
	console := trustedFirstPartySignInClient(t)

	// Run a real authorization up to the code, then rewrite the unredeemed code row to represent a
	// fresh remembered-browser skip before the real token endpoint exchanges and signs it.
	rawCode, askedPwd, askedOTP := authorizeCodeOn(t, browser, console, user,
		func() string { return otptest.PreviousStepCode(t, secret) }, nil)
	require.True(t, askedPwd && askedOTP)
	passwordTime := time.Now().UTC().Truncate(time.Second)

	storedCode, err := database.GetCodeByCodeHash(ctx, nil, hashutil.HashString(rawCode), false)
	require.NoError(t, err)
	require.NotNil(t, storedCode)
	storedCode.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser
	storedCode.ACRLevel = record.ACRLevel2Optional
	storedCode.AuthenticatedAt = passwordTime
	require.NoError(t, database.UpdateCode(ctx, nil, storedCode))

	originalTokens := postToTokenEndpoint(t, browser, appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {console.identifier},
		"client_secret": {console.secret},
		"code":          {rawCode},
		"redirect_uri":  {console.redirectURI},
		"code_verifier": {testCodeVerifier},
	})
	originalAccess, ok := originalTokens["access_token"].(string)
	require.True(t, ok, "an access token is issued: %v", originalTokens)
	originalRefresh, ok := originalTokens["refresh_token"].(string)
	require.True(t, ok, "a refresh token is issued: %v", originalTokens)

	originalClaims := tokenClaims(t, originalAccess)
	assert.Equal(t, "urn:goiabada:level2_optional", originalClaims["acr"])
	assert.Equal(t, []any{"pwd", "remembered_browser"}, originalClaims["amr"])
	assert.Equal(t, passwordTime, authTimeOf(t, originalAccess).UTC())

	// Brand-new marked grant is challenged immediately; six refusals spend none of the 5/hour
	// account_export limit and write no exported_own_user_data audit row.
	for i := 0; i < 6; i++ {
		assertStepUpRefusal(t, getAccountExport(t, originalAccess, "gzip"))
	}

	// DPoP wire check (RFC 9449 §§7.1-2, RFC 9470 §3): issue a proof-bound console token from a
	// fresh marked code and call GET /api/v1/account/export with a valid resource DPoP proof.
	dpopCode, _, _ := authorizeCodeOn(t, browser, console, user, nil, nil)
	storedDPoPCode, err := database.GetCodeByCodeHash(ctx, nil, hashutil.HashString(dpopCode), false)
	require.NoError(t, err)
	require.NotNil(t, storedDPoPCode)
	storedDPoPCode.AuthMethods = oidc.AuthMethodPassword.String() + " " + oidc.AMRRememberedBrowser
	storedDPoPCode.ACRLevel = record.ACRLevel2Optional
	storedDPoPCode.AuthenticatedAt = passwordTime
	require.NoError(t, database.UpdateCode(ctx, nil, storedDPoPCode))

	dpopKey := dpoptest.RFC7517Key(t)
	dpopTokens := redeemWithDPoP(t, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {dpopCode},
		"redirect_uri":  {console.redirectURI},
		"code_verifier": {testCodeVerifier},
	}, console.identifier, console.secret, dpopKey)
	dpopAccess, ok := dpopTokens["access_token"].(string)
	require.True(t, ok, "a DPoP-bound access token is issued: %v", dpopTokens)

	dpopProof := dpopKey.ResourceProof(t, http.MethodGet, resourceURL(accountExportPath), time.Now(), dpopAccess)
	dpopAnswer := callResource(t, http.MethodGet, accountExportPath, "DPoP "+dpopAccess, []string{dpopProof}, nil)
	require.Equal(t, http.StatusUnauthorized, dpopAnswer.status, "%v", dpopAnswer.body)
	assert.Equal(t, []string{stepUpDPoPChallenge}, dpopAnswer.challenge)
	assert.Equal(t, map[string]any{
		"error_code":        "INSUFFICIENT_USER_AUTHENTICATION",
		"error_description": stepUpErrorDescription,
	}, dpopAnswer.body)
	assert.Empty(t, dpopAnswer.header.Get("Content-Disposition"))

	// Separate real prompt=login OTP grant for the same user on the same still-live session.
	sessionBefore := theSession(t, user.ID)
	steppedUp := signInOn(t, browser, console, user,
		func() string { return otptest.Code(t, secret, time.Now()) }, signInAgain)
	require.True(t, steppedUp.askedPassword, "prompt=login asks for the password")
	require.True(t, steppedUp.askedCode, "acr_values=urn:goiabada:level2_optional asks for the real OTP code")

	steppedUpClaims := tokenClaims(t, steppedUp.accessToken(t))
	assert.Equal(t, "urn:goiabada:level2_optional", steppedUpClaims["acr"])
	assert.Equal(t, []any{"pwd", "otp", "mfa"}, steppedUpClaims["amr"])

	sessionAfter := theSession(t, user.ID)
	assert.Equal(t, sessionBefore.ID, sessionAfter.ID, "the existing browser session stays live")
	assert.Equal(t, sessionBefore.SessionIdentifier, sessionAfter.SessionIdentifier)

	// Explicit download with the replacement OTP grant succeeds and writes one audit row.
	download := getAccountExport(t, steppedUp.accessToken(t), "")
	require.Equal(t, http.StatusOK, download.status, "%s", download.raw)
	assertOwnExportEvents(t, user.ID, 1)

	// Refreshing the original marked grant afterwards still carries its original acr, amr and
	// auth_time and is still challenged; the later strong sign-in on the session does not upgrade
	// the original grant.
	refreshed := postToTokenEndpoint(t, createHTTPClient(t), appConfig.AuthServer.BaseURL+"/auth/token/", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {console.identifier},
		"client_secret": {console.secret},
		"refresh_token": {originalRefresh},
	})
	refreshedAccess, ok := refreshed["access_token"].(string)
	require.True(t, ok, "the original grant refreshes: %v", refreshed)

	refreshedClaims := tokenClaims(t, refreshedAccess)
	assert.Equal(t, "urn:goiabada:level2_optional", refreshedClaims["acr"])
	assert.Equal(t, []any{"pwd", "remembered_browser"}, refreshedClaims["amr"])
	assert.Equal(t, passwordTime, authTimeOf(t, refreshedAccess).UTC())

	assertStepUpRefusal(t, getAccountExport(t, refreshedAccess, ""))
	assertOwnExportEvents(t, user.ID, 1)
}
