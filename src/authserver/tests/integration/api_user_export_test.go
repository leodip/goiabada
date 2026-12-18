package integration

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/hashutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GET /api/v1/admin/users/{id}/export (#781): what the auth server holds about one user, but for
// the attributes no app receives (#782 decision 8), as one JSON document named for download. It answers only a token that reads both the users and the
// audit log (decision 1), is gzip-compressed for a caller that accepts it and never cached
// (decision 5), is named user-<id>-<date>.json (decision 6), and writes exported_user_data naming
// the user and who exported them (decision 8).

func userExportPath(id any) string {
	return fmt.Sprintf("/api/v1/admin/users/%v/export", id)
}

// exportAnswer is one export's answer: the status, the headers, and the body as it came off the
// wire, before any decompression.
type exportAnswer struct {
	status int
	header http.Header
	raw    []byte
}

// getUserExport asks for the export with the Accept-Encoding given, empty for none. The transport
// is told not to ask for gzip itself, so what arrives is what the server sent.
func getUserExport(t *testing.T, accessToken string, id any, acceptEncoding string) exportAnswer {
	t.Helper()
	return getExportAt(t, accessToken, userExportPath(id), acceptEncoding)
}

// getExportAt is getUserExport for the export at path, the administrator's or the account's own.
func getExportAt(t *testing.T, accessToken, path, acceptEncoding string) exportAnswer {
	t.Helper()
	return getExportURL(t, accessToken, appConfig.AuthServer.BaseURL+path, acceptEncoding)
}

func getExportURL(t *testing.T, accessToken, targetURL, acceptEncoding string) exportAnswer {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	require.NoError(t, err)
	if accessToken != "" {
		req.Header.Set("Authorization", "Bearer "+accessToken)
	}
	if acceptEncoding != "" {
		req.Header.Set("Accept-Encoding", acceptEncoding)
	}
	client := &http.Client{Transport: wrapTransportForIntegrationGate(&http.Transport{
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
		DisableCompression: true,
	})}
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return exportAnswer{status: resp.StatusCode, header: resp.Header, raw: raw}
}

// document is the answer's JSON, unpacked from gzip when the answer says it is gzip.
func (a exportAnswer) document(t *testing.T) []byte {
	t.Helper()
	if a.header.Get("Content-Encoding") != "gzip" {
		return a.raw
	}
	reader, err := gzip.NewReader(bytes.NewReader(a.raw))
	require.NoError(t, err)
	plain, err := io.ReadAll(reader)
	require.NoError(t, err)
	return plain
}

// The secrets seeded on the exported user, none of which the answer may carry.
type exportSecrets struct {
	password, passwordHash, otpSecret, emailCode, resetCodeHash, recoveryCodeHash string
}

// newExportedUser is a user with a profile, an address, a phone and every secret the users table
// holds, plus a set of recovery codes.
func newExportedUser(t *testing.T) (*record.User, exportSecrets) {
	t.Helper()
	ctx := context.Background()
	secrets := exportSecrets{
		password:         fake.Password(14),
		otpSecret:        "EXPORTOTPSEED" + fake.LetterN(12),
		emailCode:        "export-email-code-" + fake.LetterN(8),
		resetCodeHash:    hashutil.HashString("export-reset-code-" + fake.LetterN(8)),
		recoveryCodeHash: hashutil.HashString("export-recovery-code-" + fake.LetterN(8)),
	}
	secrets.passwordHash = hashTestPassword(t, secrets.password)
	otpSealed, err := dataCipher.Encrypt(secrets.otpSecret)
	require.NoError(t, err)
	emailCodeSealed, err := dataCipher.Encrypt(secrets.emailCode)
	require.NoError(t, err)

	user := &record.User{
		Enabled:                        true,
		Subject:                        fake.UUID(),
		Username:                       "Export" + strings.ToLower(fake.LetterN(8)),
		GivenName:                      "Ana",
		MiddleName:                     "Maria",
		FamilyName:                     "Silva",
		Nickname:                       "Aninha",
		Website:                        "https://ana.example.com",
		Gender:                         "female",
		Email:                          "export-" + strings.ToLower(fake.LetterN(10)) + "@example.com",
		EmailVerified:                  true,
		EmailVerificationCodeEncrypted: emailCodeSealed,
		EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now().UTC(), Valid: true},
		ZoneInfoCountryName:            "Brazil",
		ZoneInfo:                       "America/Sao_Paulo",
		Locale:                         "pt-BR",
		BirthDate:                      sql.NullTime{Time: time.Date(1990, 5, 17, 0, 0, 0, 0, time.UTC), Valid: true},
		PhoneNumberCountryUniqueID:     "BRA_0",
		PhoneNumberCountryCallingCode:  "+55",
		PhoneNumber:                    "11 91234-5678",
		PhoneNumberVerified:            true,
		AddressLine1:                   "Rua das Flores 10",
		AddressLine2:                   "Apto 3",
		AddressLocality:                "São Paulo",
		AddressRegion:                  "SP",
		AddressPostalCode:              "01000-000",
		AddressCountry:                 "Brazil",
		PasswordHash:                   secrets.passwordHash,
		OTPSecretEncrypted:             otpSealed,
		OTPEnabled:                     true,
		ForgotPasswordCodeHash:         secrets.resetCodeHash,
	}
	require.NoError(t, database.CreateUser(ctx, nil, user))
	t.Cleanup(func() { _ = database.DeleteUser(context.Background(), nil, user.ID) })
	require.NoError(t, database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		return database.ReplaceUserRecoveryCodes(ctx, tx, user.ID, []string{secrets.recoveryCodeHash})
	}))

	stored, err := database.GetUserByID(ctx, nil, user.ID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	return stored, secrets
}

// expectedExport is the document for the user, exportedAt and auditEvents aside, written out by hand
// from decision 3: the wrapper, the identifiers, the user as GET /api/v1/admin/users/{id} answers
// it, and the parts a user with nothing else holds, empty.
func expectedExport(user *record.User, issuer string) string {
	return fmt.Sprintf(`{
		"formatVersion": 1,
		"issuer": %q,
		"identifiers": {"id": %d, "subject": %q, "email": %q, "emailDigest": %q,
			"username": %q, "usernameDigest": %q},
		"user": {
			"id": %d, "createdAt": %s, "updatedAt": %s, "enabled": true, "subject": %q,
			"username": %q, "givenName": "Ana", "middleName": "Maria", "familyName": "Silva",
			"nickname": "Aninha", "website": "https://ana.example.com", "gender": "female",
			"email": %q, "emailVerified": true, "pendingEmail": "", "zoneInfoCountryName": "Brazil",
			"zoneInfo": "America/Sao_Paulo", "locale": "pt-BR", "pageLanguage": "",
			"birthDate": %s, "phoneNumberCountryUniqueId": "BRA_0",
			"phoneNumberCountryCallingCode": "+55", "phoneNumber": "11 91234-5678",
			"phoneNumberVerified": true, "addressLine1": "Rua das Flores 10", "addressLine2": "Apto 3",
			"addressLocality": "São Paulo", "addressRegion": "SP", "addressPostalCode": "01000-000",
			"addressCountry": "Brazil", "otpEnabled": true, "otpAuthenticatorDisabled": false
		},
		"attributes": [],
		"groups": [],
		"permissions": [],
		"roles": [],
		"consents": [],
		"sessions": [],
		"rememberedBrowsers": [],
		"refreshTokens": [],
		"legalDocumentAcceptances": [],
		"profilePicture": null
	}`, issuer,
		user.ID, user.Subject, user.Email, sha256Hex(user.Email),
		user.Username, sha256Hex(strings.ToLower(user.Username)),
		user.ID, jsonTime(user.CreatedAt), jsonTime(user.UpdatedAt), user.Subject,
		user.Username, user.Email, jsonTime(user.BirthDate))
}

// jsonTime is a stored time as the admin API writes it: the instant, or null when none is stored.
// The values are the row read back, since each engine keeps its own precision.
func jsonTime(stored sql.NullTime) string {
	if !stored.Valid {
		return "null"
	}
	return `"` + stored.Time.Format(time.RFC3339Nano) + `"`
}

// storedIssuer is the issuer in the settings row, which the document names.
func storedIssuer(t *testing.T) string {
	t.Helper()
	settings, err := database.GetSettingsByID(context.Background(), nil, 1)
	require.NoError(t, err)
	require.NotNil(t, settings)
	return settings.Issuer
}

// assertTheExport holds a 200 to the user's document, its headers and exportedAt, and answers the
// document's exportedAt. The only audit events such a user has are the earlier exports' own.
func assertTheExport(t *testing.T, answer exportAnswer, user *record.User, before, after time.Time) time.Time {
	t.Helper()
	require.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)
	assert.Equal(t, "application/json", answer.header.Get("Content-Type"))
	assert.Equal(t, "no-store", answer.header.Get("Cache-Control"), "the export is never cached")
	assert.Contains(t, answer.header.Values("Vary"), "Accept-Encoding")

	var parts map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(answer.document(t), &parts))
	var exportedAt time.Time
	require.NoError(t, json.Unmarshal(parts["exportedAt"], &exportedAt))
	assert.WithinRange(t, exportedAt, before.Add(-time.Minute), after.Add(time.Minute))
	delete(parts, "exportedAt")
	var events []api.UserExportAuditEventResponse
	require.NoError(t, json.Unmarshal(parts["auditEvents"], &events))
	require.NotNil(t, events, "auditEvents is a list")
	for _, event := range events {
		assert.Equal(t, audit.EventExportedUserData, event.AuditEvent)
	}
	delete(parts, "auditEvents")
	rest, err := json.Marshal(parts)
	require.NoError(t, err)
	assert.JSONEq(t, expectedExport(user, storedIssuer(t)), string(rest))

	assert.Equal(t, fmt.Sprintf(`attachment; filename="user-%d-%s.json"`, user.ID, exportedAt.UTC().Format("2006-01-02")),
		answer.header.Get("Content-Disposition"))
	return exportedAt
}

func TestAPIUserExport_AnswersTheUsersDocument(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)
	user, _ := newExportedUser(t)
	before := time.Now().UTC()

	answer := getUserExport(t, adminToken, user.ID, "")
	after := time.Now().UTC()

	assertTheExport(t, answer, user, before, after)
	assert.Empty(t, answer.header.Get("Content-Encoding"), "a caller that names no encoding gets plain JSON")
}

// The 200 is gzip for a caller that accepts gzip, and plain JSON for one that refuses it.
func TestAPIUserExport_GzipForACallerThatAcceptsIt(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)
	user, _ := newExportedUser(t)

	for _, c := range []struct {
		acceptEncoding string
		gzip           bool
	}{
		{"gzip", true},
		{"gzip, deflate, br", true},
		{"br;q=1, gzip;q=0.5", true},
		{"gzip;q=0", false},
		{"identity", false},
	} {
		t.Run(c.acceptEncoding, func(t *testing.T) {
			before := time.Now().UTC()

			answer := getUserExport(t, adminToken, user.ID, c.acceptEncoding)
			after := time.Now().UTC()

			if c.gzip {
				assert.Equal(t, "gzip", answer.header.Get("Content-Encoding"))
				assert.Equal(t, []byte{0x1f, 0x8b}, answer.raw[:2], "the body on the wire is gzip")
			} else {
				assert.Empty(t, answer.header.Get("Content-Encoding"))
			}
			assertTheExport(t, answer, user, before, after)
		})
	}
}

// assertExactExportedRememberedBrowserKeys checks that an exported rememberedBrowsers entry
// carries only the five safe display fields and omits managementId, internal row ID, generations,
// session link, user agent, secret and digest (#1170 decisions 6 and 13).
func assertExactExportedRememberedBrowserKeys(t *testing.T, item map[string]any) {
	t.Helper()
	wantKeys := []string{"browserName", "browserOS", "createdAt", "lastUsedAt", "expiresAt"}
	gotKeys := make([]string, 0, len(item))
	for k := range item {
		gotKeys = append(gotKeys, k)
	}
	assert.ElementsMatch(t, wantKeys, gotKeys, "exported remembered browser must carry only the 5 display fields")
}

// Nothing secret is in the document: the raw body holds none of the secrets seeded on the user,
// remembered-browser secrets/digests/management IDs, non-active or foreign browser labels, or
// stripped replacement initiating_user_id, and every exported remembered browser and audit entry
// conforms to its field allowlist.
func TestAPIUserExport_HoldsNoSecret(t *testing.T) {
	requireDatabaseAuditLogs(t)
	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 30
	})
	ctx := context.Background()
	adminToken, _ := createAdminClientWithToken(t)
	user, secrets := newExportedUser(t)
	otherUser, _ := newExportedUser(t)

	now := time.Now().UTC().Truncate(time.Microsecond)
	activeSecretRaw := strings.ReplaceAll(fake.UUID(), "-", "") + strings.ReplaceAll(fake.UUID(), "-", "")
	activeSecret, ok := rememberedbrowser.ParseSecret(activeSecretRaw)
	require.True(t, ok)
	activeDigest := activeSecret.Digest()
	activeDigestHex := hashutil.HashString(activeSecretRaw)
	activeEntry := &record.RememberedBrowser{
		UserID:              user.ID,
		ManagementID:        strings.ReplaceAll(fake.UUID(), "-", ""),
		BrowserName:         "SecretCheckActive",
		BrowserOS:           "Linux",
		CreatedAt:           now.Add(-2 * time.Hour),
		LastUsedAt:          sql.NullTime{Time: now.Add(-time.Hour), Valid: true},
		ExpiresAt:           now.Add(15 * 24 * time.Hour),
		AuthStateGeneration: user.AuthStateGeneration,
		Level2Generation:    user.Level2Generation,
	}
	require.NoError(t, database.CreateRememberedBrowser(ctx, nil, activeEntry, activeDigest))

	expiredEntry := seedRememberedBrowserEntry(t, user, "SecretCheckExpired", "Windows", now.Add(-5*time.Hour), now.Add(-time.Minute), sql.NullTime{}, user.AuthStateGeneration, user.Level2Generation)
	staleAuthEntry := seedRememberedBrowserEntry(t, user, "SecretCheckStaleAuth", "macOS", now.Add(-3*time.Hour), now.Add(10*24*time.Hour), sql.NullTime{}, user.AuthStateGeneration+1, user.Level2Generation)
	staleOTPEntry := seedRememberedBrowserEntry(t, user, "SecretCheckStaleOTP", "iOS", now.Add(-3*time.Hour), now.Add(10*24*time.Hour), sql.NullTime{}, user.AuthStateGeneration, user.Level2Generation+1)
	foreignEntry := seedRememberedBrowserEntry(t, otherUser, "SecretCheckForeign", "Android", now.Add(-2*time.Hour), now.Add(10*24*time.Hour), sql.NullTime{}, otherUser.AuthStateGeneration, otherUser.Level2Generation)
	deletedEntry := seedRememberedBrowserEntry(t, user, "SecretCheckDeleted", "FreeBSD", now.Add(-2*time.Hour), now.Add(10*24*time.Hour), sql.NullTime{}, user.AuthStateGeneration, user.Level2Generation)
	deletedOK, err := database.DeleteRememberedBrowserByUserIDAndManagementID(ctx, nil, user.ID, deletedEntry.ManagementID)
	require.NoError(t, err)
	require.True(t, deletedOK)

	const initiatingUserIDSentinel = int64(987654321)
	replacementAudit := &record.AuditLog{
		AuditEvent: audit.EventRememberedBrowserForgotten,
		RequestID:  "export-rb-replace-" + fake.LetterN(8),
		Details: fmt.Sprintf(
			`{"actor_source":"sign_in","affected_count":1,"client_id":100,"initiating_user_id":%d,"reason":"replaced","user_id":%d}`,
			initiatingUserIDSentinel, user.ID,
		),
		UserID: sql.NullInt64{Int64: user.ID, Valid: true},
	}
	require.NoError(t, database.CreateAuditLog(ctx, nil, replacementAudit))

	answer := getUserExport(t, adminToken, user.ID, "")

	require.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)
	body := string(answer.raw)
	for name, secret := range map[string]string{
		"the password":                       secrets.password,
		"the password hash":                  secrets.passwordHash,
		"the OTP secret":                     secrets.otpSecret,
		"the email verification code":        secrets.emailCode,
		"the password reset code hash":       secrets.resetCodeHash,
		"the recovery code's hash":           secrets.recoveryCodeHash,
		"the sealed OTP secret, base64":      base64.StdEncoding.EncodeToString(user.OTPSecretEncrypted),
		"the remembered-browser raw secret":  activeSecretRaw,
		"the remembered-browser digest":      activeDigestHex,
		"the active management ID":           activeEntry.ManagementID,
		"the expired management ID":          expiredEntry.ManagementID,
		"the stale auth management ID":       staleAuthEntry.ManagementID,
		"the stale OTP management ID":        staleOTPEntry.ManagementID,
		"the foreign management ID":          foreignEntry.ManagementID,
		"the deleted management ID":          deletedEntry.ManagementID,
		"the expired browser label":          "SecretCheckExpired",
		"the stale auth browser label":       "SecretCheckStaleAuth",
		"the stale OTP browser label":        "SecretCheckStaleOTP",
		"the foreign browser label":          "SecretCheckForeign",
		"the deleted browser label":          "SecretCheckDeleted",
		"the initiating user ID sentinel":    fmt.Sprint(initiatingUserIDSentinel),
		"the initiating_user_id details key": "initiating_user_id",
	} {
		assert.NotContains(t, body, secret, name)
	}
	lowered := strings.ToLower(body)
	for _, key := range []string{"password", "otpsecret", "recoverycode", "verificationcode", "managementid", "secrethash", "authstategeneration", "otpconfiggeneration"} {
		assert.NotContains(t, lowered, key)
	}

	var doc struct {
		RememberedBrowsers []map[string]any                   `json:"rememberedBrowsers"`
		AuditEvents        []api.UserExportAuditEventResponse `json:"auditEvents"`
	}
	require.NoError(t, json.Unmarshal(answer.raw, &doc))
	require.Len(t, doc.RememberedBrowsers, 1)
	assertExactExportedRememberedBrowserKeys(t, doc.RememberedBrowsers[0])
	assert.Equal(t, "SecretCheckActive", doc.RememberedBrowsers[0]["browserName"])
	assert.Equal(t, "Linux", doc.RememberedBrowsers[0]["browserOS"])

	var foundReplacement bool
	for _, ev := range doc.AuditEvents {
		if ev.RequestID == replacementAudit.RequestID {
			foundReplacement = true
			var details map[string]any
			dec := json.NewDecoder(strings.NewReader(ev.Details))
			dec.UseNumber()
			require.NoError(t, dec.Decode(&details))
			gotDetailKeys := make([]string, 0, len(details))
			for k := range details {
				gotDetailKeys = append(gotDetailKeys, k)
			}
			assert.ElementsMatch(t, []string{"actor_source", "affected_count", "client_id", "reason", "user_id"}, gotDetailKeys)
			assert.Equal(t, "sign_in", details["actor_source"])
			assert.Equal(t, "replaced", details["reason"])
			assert.Equal(t, json.Number("1"), details["affected_count"])
		}
	}
	assert.True(t, foundReplacement, "replacement audit event must be present with initiating_user_id stripped")
}

// The export answers only a token that reads both the users and the audit log: admin-read, manage,
// or one of the four pairs joining a user reader (manage-users or read-users) with an audit-log
// reader (manage-settings or read-audit-log). Any single scope outside admin-read and manage is
// refused 403 INSUFFICIENT_SCOPE (#781 decision 1, #1131 decision 4).
func TestAPIUserExport_TheScopeRule(t *testing.T) {
	user, _ := newExportedUser(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, adminClient.ID) })

	for _, c := range []struct {
		permission string
		status     int
	}{
		{builtin.AdminReadPermissionIdentifier, http.StatusOK},
		{builtin.ManagePermissionIdentifier, http.StatusOK},
		{builtin.ManageUsersPermissionIdentifier, http.StatusForbidden},
		{builtin.ManageSettingsPermissionIdentifier, http.StatusForbidden},
		{builtin.ManageClientsPermissionIdentifier, http.StatusForbidden},
		{builtin.ReadUsersPermissionIdentifier, http.StatusForbidden},
		{builtin.ReadAuditLogPermissionIdentifier, http.StatusForbidden},
	} {
		t.Run("a client holding "+c.permission, func(t *testing.T) {
			token, client := createClientWithGranularScope(t, c.permission)
			t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, client.ID) })

			answer := getUserExport(t, token, user.ID, "")

			assert.Equal(t, c.status, answer.status, "%s", answer.raw)
			if c.status == http.StatusForbidden {
				assertExportErrorCode(t, answer, "INSUFFICIENT_SCOPE")
			}
		})
	}

	for _, pair := range [][2]string{
		{builtin.ManageUsersPermissionIdentifier, builtin.ManageSettingsPermissionIdentifier},
		{builtin.ManageUsersPermissionIdentifier, builtin.ReadAuditLogPermissionIdentifier},
		{builtin.ReadUsersPermissionIdentifier, builtin.ManageSettingsPermissionIdentifier},
		{builtin.ReadUsersPermissionIdentifier, builtin.ReadAuditLogPermissionIdentifier},
	} {
		t.Run("a client holding "+pair[0]+" and "+pair[1], func(t *testing.T) {
			permIDs := []int64{
				authServerPermissionID(t, pair[0]),
				authServerPermissionID(t, pair[1]),
			}
			scope := builtin.AuthServerResourceIdentifier + ":" + pair[0] + " " +
				builtin.AuthServerResourceIdentifier + ":" + pair[1]
			token, _, _ := issueClientCredentialsToken(t, adminToken, scope, permIDs)

			answer := getUserExport(t, token, user.ID, "")

			assert.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)
		})
	}

	t.Run("a user holding manage-users and manage-settings", func(t *testing.T) {
		token, _ := createUserAccessTokenWithScope(t, "openid authserver:manage-users authserver:manage-settings")

		answer := getUserExport(t, token, user.ID, "")

		assert.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)
	})

	t.Run("a user holding manage-users alone", func(t *testing.T) {
		token, _ := createUserAccessTokenWithScope(t, "openid authserver:manage-users")

		answer := getUserExport(t, token, user.ID, "")

		assert.Equal(t, http.StatusForbidden, answer.status, "%s", answer.raw)
		assertExportErrorCode(t, answer, "INSUFFICIENT_SCOPE")
	})

	t.Run("no token", func(t *testing.T) {
		answer := getUserExport(t, "", user.ID, "")

		assert.Equal(t, http.StatusUnauthorized, answer.status)
	})
}

func assertExportErrorCode(t *testing.T, answer exportAnswer, code string) {
	t.Helper()
	assert.Empty(t, answer.header.Get("Content-Encoding"), "an error answer is never compressed")
	assert.Empty(t, answer.header.Get("Content-Disposition"))
	var body map[string]any
	require.NoError(t, json.Unmarshal(answer.raw, &body), "%s", answer.raw)
	assert.Equal(t, code, body["error_code"])
}

// An id that names no user is 404 and a malformed one 400, as on every route on /users/{id}, each
// uncompressed whatever the caller accepts.
func TestAPIUserExport_Refusals(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)

	answer := getUserExport(t, adminToken, 999999999, "gzip")
	assert.Equal(t, http.StatusNotFound, answer.status)
	assertExportErrorCode(t, answer, "NOT_FOUND")

	answer = getUserExport(t, adminToken, "abc", "gzip")
	assert.Equal(t, http.StatusBadRequest, answer.status)
	assertExportErrorCode(t, answer, "VALIDATION_ERROR")
}

// exportEvents is the exported_user_data rows about the user, oldest first.
func exportEvents(t *testing.T, userID int64) []record.AuditLog {
	t.Helper()
	rows, err := database.GetAuditLogsByUserID(context.Background(), nil, userID)
	require.NoError(t, err)
	var events []record.AuditLog
	for _, row := range rows {
		if row.AuditEvent == audit.EventExportedUserData {
			events = append(events, row)
		}
	}
	return events
}

// Every export writes exported_user_data, naming the user exported in user_id and who exported
// them in logged_in_user, so a user's token fills both user columns and the audit log's user filter
// lists the entry under both people (decision 8).
func TestAPIUserExport_RecordsTheExport(t *testing.T) {
	requireDatabaseAuditLogs(t)
	user, _ := newExportedUser(t)
	token, administrator := createUserAccessTokenWithScope(t, "openid authserver:manage-users authserver:manage-settings")

	answer := getUserExport(t, token, user.ID, "gzip")
	require.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)

	var events []record.AuditLog
	require.Eventually(t, func() bool {
		events = exportEvents(t, user.ID)
		return len(events) == 1
	}, afterResponseWait, 100*time.Millisecond, "one exported_user_data about the user")
	event := events[0]
	assert.Equal(t, "exported_user_data", event.AuditEvent, "the stored event name")
	assert.Equal(t, sql.NullInt64{Int64: user.ID, Valid: true}, event.UserID)
	assert.Equal(t, sql.NullInt64{Int64: administrator.ID, Valid: true}, event.LoggedInUserID)
	assert.JSONEq(t, fmt.Sprintf(`{"user_id": %d, "logged_in_user": %q}`, user.ID, administrator.Subject), event.Details)

	byAdministrator := exportEvents(t, administrator.ID)
	require.Len(t, byAdministrator, 1, "the entry is listed under the administrator too")
	assert.Equal(t, event.ID, byAdministrator[0].ID)
}

// A refused export or one of a user that does not exist writes nothing: the data never left.
func TestAPIUserExport_ARefusedExportRecordsNothing(t *testing.T) {
	requireDatabaseAuditLogs(t)
	user, _ := newExportedUser(t)
	token, administrator := createUserAccessTokenWithScope(t, "openid authserver:manage-users")

	answer := getUserExport(t, token, user.ID, "")
	require.Equal(t, http.StatusForbidden, answer.status)

	// A later export's event is what bounds the wait: once it is stored, the refused one would be too.
	adminToken, _ := createAdminClientWithToken(t)
	require.Equal(t, http.StatusOK, getUserExport(t, adminToken, user.ID, "").status)
	require.Eventually(t, func() bool { return len(exportEvents(t, user.ID)) >= 1 }, afterResponseWait, 100*time.Millisecond)

	assert.Len(t, exportEvents(t, user.ID), 1, "only the admitted export is recorded")
	assert.Empty(t, exportEvents(t, administrator.ID), "nothing names the refused caller")
}

// exportedUserParts is what newExportedUserParts seeds about a user beside the profile, read back
// from the database, since each engine keeps its own time precision.
type exportedUserParts struct {
	attributes      [2]*record.UserAttribute
	group           *record.Group
	groupAttr       *record.GroupAttribute
	resource        *record.Resource
	groupPerm       *record.Permission
	directPerm      *record.Permission
	directRolePerm  *record.Permission
	groupRolePerm   *record.Permission
	directRole      *record.Role
	emptyDirectRole *record.Role
	groupRole       *record.Role
	client          *record.Client
	clientSecret    string
	consent         *record.UserConsent
	liveSession     *record.UserSession
	acceptances     *acceptancesFixture
	picture         []byte
}

// newExportedUserParts gives the user one or more of each part the admin API reads about a user:
// two attributes an app receives and one no app receives, a group with an attribute an app
// receives, one no app receives, a permission of its own and a role, a permission granted directly,
// two direct roles (one with a permission and one empty), a consent, a live session with the app
// it served and one past its idle timeout, three legal document acceptances (one of a retired
// document), and a profile picture.
func newExportedUserParts(t *testing.T, user *record.User) exportedUserParts {
	t.Helper()
	ctx := context.Background()
	var p exportedUserParts
	suffix := strings.ToLower(fake.LetterN(8))

	for i, attribute := range []*record.UserAttribute{
		{Key: "employee_number", Value: "E-1001", IncludeInAccessToken: true, UserID: user.ID},
		{Key: "department", Value: "Sales", IncludeInIDToken: true, UserID: user.ID},
	} {
		require.NoError(t, database.CreateUserAttribute(ctx, nil, attribute))
		stored, err := database.GetUserAttributeByID(ctx, nil, attribute.ID)
		require.NoError(t, err)
		p.attributes[i] = stored
	}
	// No app receives it: an administrators' own note, which the document leaves out (#782
	// decision 8).
	require.NoError(t, database.CreateUserAttribute(ctx, nil, &record.UserAttribute{
		Key: "administrators_note", Value: exportedUserNote, UserID: user.ID}))

	p.resource = createTestResource(t, "export-resource-"+suffix, "Export resource")
	t.Cleanup(func() { _ = database.DeleteResource(context.Background(), nil, p.resource.ID) })
	p.groupPerm = createTestPermission(t, p.resource.ID, "orders-read-"+suffix, "Read orders")
	p.directPerm = createTestPermission(t, p.resource.ID, "orders-export-"+suffix, "Export orders")
	p.directRolePerm = createTestPermission(t, p.resource.ID, "orders-approve-"+suffix, "Approve orders")
	p.groupRolePerm = createTestPermission(t, p.resource.ID, "orders-audit-"+suffix, "Audit orders")

	p.directRole = &record.Role{
		RoleIdentifier:       "export-approver-" + suffix,
		Description:          "Approves orders",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
	}
	require.NoError(t, database.CreateRole(ctx, nil, p.directRole))
	t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, p.directRole.ID) })
	require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{
		RoleID: p.directRole.ID, PermissionID: p.directRolePerm.ID,
	}))
	p.emptyDirectRole = &record.Role{
		RoleIdentifier:       "export-viewer-" + suffix,
		Description:          "No permissions yet",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
	}
	require.NoError(t, database.CreateRole(ctx, nil, p.emptyDirectRole))
	t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, p.emptyDirectRole.ID) })
	p.groupRole = &record.Role{
		RoleIdentifier:       "export-auditor-" + suffix,
		Description:          "Audits orders",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
	}
	require.NoError(t, database.CreateRole(ctx, nil, p.groupRole))
	t.Cleanup(func() { _ = database.DeleteRole(context.Background(), nil, p.groupRole.ID) })
	require.NoError(t, database.CreateRolePermission(ctx, nil, &record.RolePermission{
		RoleID: p.groupRole.ID, PermissionID: p.groupRolePerm.ID,
	}))

	group := createTestGroup(t)
	t.Cleanup(func() { _ = database.DeleteGroup(context.Background(), nil, group.ID) })
	attribute := createTestGroupAttribute(t, group.ID, "region", "south")
	require.NoError(t, database.CreateGroupAttribute(ctx, nil, &record.GroupAttribute{
		Key: "group_note", Value: exportedGroupNote, GroupID: group.ID}))
	createTestGroupPermission(t, group.ID, p.groupPerm.ID)
	require.NoError(t, database.CreateGroupRole(ctx, nil, &record.GroupRole{GroupID: group.ID, RoleID: p.groupRole.ID}))
	require.NoError(t, database.CreateUserGroup(ctx, nil, &record.UserGroup{UserID: user.ID, GroupID: group.ID}))
	require.NoError(t, database.CreateUserPermission(ctx, nil, &record.UserPermission{UserID: user.ID, PermissionID: p.directPerm.ID}))
	require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID, RoleID: p.directRole.ID}))
	require.NoError(t, database.CreateUserRole(ctx, nil, &record.UserRole{UserID: user.ID, RoleID: p.emptyDirectRole.ID}))
	var err error
	p.group, err = database.GetGroupByID(ctx, nil, group.ID)
	require.NoError(t, err)
	p.groupAttr, err = database.GetGroupAttributeByID(ctx, nil, attribute.ID)
	require.NoError(t, err)

	p.clientSecret = "export-client-secret-" + fake.LetterN(12)
	p.client = &record.Client{
		ClientIdentifier:         "export-app-" + suffix,
		ClientSecretEncrypted:    []byte(p.clientSecret),
		Description:              "The export app",
		Enabled:                  true,
		ConsentRequired:          true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel1,
	}
	require.NoError(t, database.CreateClient(ctx, nil, p.client))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, p.client.ID) })

	consent := &record.UserConsent{UserID: user.ID, ClientID: p.client.ID, Scope: "openid profile",
		GrantedAt: sql.NullTime{Time: time.Now().UTC().Add(-time.Hour), Valid: true}}
	require.NoError(t, database.CreateUserConsent(ctx, nil, consent))
	p.consent, err = database.GetUserConsentByID(ctx, nil, consent.ID)
	require.NoError(t, err)

	live := createTestUserSession(t, user.ID, fake.UUID())
	t.Cleanup(func() { _ = database.DeleteUserSession(context.Background(), nil, live.ID) })
	now := time.Now().UTC()
	require.NoError(t, database.CreateUserSessionClient(ctx, nil, &record.UserSessionClient{
		UserSessionID: live.ID, ClientID: p.client.ID, Started: now.Add(-time.Hour), LastAccessed: now.Add(-5 * time.Minute)}))
	p.liveSession, err = database.GetUserSessionByID(ctx, nil, live.ID)
	require.NoError(t, err)
	expired := &record.UserSession{
		SessionIdentifier: fake.UUID(),
		Started:           now.Add(-25 * time.Hour),
		LastAccessed:      now.Add(-24 * time.Hour),
		AuthMethods:       "pwd",
		ACRLevel:          "urn:goiabada:pwd",
		AuthTime:          now.Add(-25 * time.Hour),
		Level1AuthTime:    now.Add(-25 * time.Hour),
		IPAddress:         "192.0.2.99",
		UserID:            user.ID,
	}
	require.NoError(t, database.CreateUserSession(ctx, nil, expired))
	t.Cleanup(func() { _ = database.DeleteUserSession(context.Background(), nil, expired.ID) })

	p.acceptances = newAcceptancesFixture(t, user)

	// The first eight bytes of a PNG, and a byte past them.
	p.picture = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00}
	require.NoError(t, database.CreateUserProfilePicture(ctx, nil, &record.UserProfilePicture{
		UserID: user.ID, Picture: p.picture, ContentType: "image/png"}))
	return p
}

// The values of the user's and the group's attribute that no app receives, which the document
// leaves out (#782 decision 8).
const (
	exportedUserNote  = "administrators-note-slow-to-answer"
	exportedGroupNote = "group-note-under-review"
)

// jsonInstant is a stored instant as the admin API writes it.
func jsonInstant(stored time.Time) string {
	return `"` + stored.Format(time.RFC3339Nano) + `"`
}

// expectedExportParts is the document's attributes, groups, permissions, roles, consents, sessions
// and profile picture for the seeded parts, written out by hand: each entry as the matching admin
// API read answers it (roles with identifier, description and permissions only), every list in id
// order, the attributes no app receives left out (#782 decision 8), the expired session left out
// and no session current.
func expectedExportParts(user *record.User, p exportedUserParts) string {
	resource := fmt.Sprintf(`{"id": %d, "resourceIdentifier": %q, "description": "Export resource", "isSystemLevelResource": false}`,
		p.resource.ID, p.resource.ResourceIdentifier)
	s := p.liveSession
	return fmt.Sprintf(`{
		"attributes": [
			{"id": %d, "createdAt": %s, "updatedAt": %s, "key": "employee_number", "value": "E-1001",
				"includeInIdToken": false, "includeInAccessToken": true, "userId": %d},
			{"id": %d, "createdAt": %s, "updatedAt": %s, "key": "department", "value": "Sales",
				"includeInIdToken": true, "includeInAccessToken": false, "userId": %d}
		],
		"groups": [
			{"id": %d, "createdAt": %s, "updatedAt": %s, "groupIdentifier": %q, "description": "Test Group",
				"includeInIdToken": true, "includeInAccessToken": false, "memberCount": 1, "clientMemberCount": 0,
				"attributes": [
					{"id": %d, "createdAt": %s, "updatedAt": %s, "key": "region", "value": "south",
						"includeInIdToken": true, "includeInAccessToken": false, "groupId": %d}
				],
				"permissions": [
					{"id": %d, "permissionIdentifier": %q, "description": "Read orders", "resourceId": %d, "resource": %s}
				],
				"roles": [
					{"roleIdentifier": %q, "description": "Audits orders", "permissions": [
						{"id": %d, "permissionIdentifier": %q, "description": "Audit orders", "resourceId": %d, "resource": %s}
					]}
				]}
		],
		"permissions": [
			{"id": %d, "permissionIdentifier": %q, "description": "Export orders", "resourceId": %d, "resource": %s}
		],
		"roles": [
			{"roleIdentifier": %q, "description": "Approves orders", "permissions": [
				{"id": %d, "permissionIdentifier": %q, "description": "Approve orders", "resourceId": %d, "resource": %s}
			]},
			{"roleIdentifier": %q, "description": "No permissions yet", "permissions": []}
		],
		"consents": [
			{"id": %d, "createdAt": %s, "updatedAt": %s, "clientId": %d, "userId": %d, "scope": "openid profile",
				"grantedAt": %s, "clientIdentifier": %q, "clientName": %q, "clientNameUnverified": false,
				"clientDescription": "The export app"}
		],
		"sessions": [
			{"id": %d, "createdAt": %s, "updatedAt": %s, "sessionIdentifier": %q, "started": %s, "lastAccessed": %s,
				"authMethods": "pwd", "acrLevel": "urn:goiabada:pwd", "authTime": %s, "ipAddress": "192.168.1.100",
				"deviceName": "Test Device", "deviceType": "computer", "deviceOS": "linux", "userAgent": %q,
				"userId": %d, "isCurrent": false, "keptSignedIn": false, "clientIdentifiers": [%q],
				"clients": [{"clientIdentifier": %q, "name": %q, "nameUnverified": false}]}
		],
		"profilePicture": {"contentType": "image/png", "data": "iVBORw0KGgoA"}
	}`,
		p.attributes[0].ID, jsonTime(p.attributes[0].CreatedAt), jsonTime(p.attributes[0].UpdatedAt), user.ID,
		p.attributes[1].ID, jsonTime(p.attributes[1].CreatedAt), jsonTime(p.attributes[1].UpdatedAt), user.ID,
		p.group.ID, jsonTime(p.group.CreatedAt), jsonTime(p.group.UpdatedAt), p.group.GroupIdentifier,
		p.groupAttr.ID, jsonTime(p.groupAttr.CreatedAt), jsonTime(p.groupAttr.UpdatedAt), p.group.ID,
		p.groupPerm.ID, p.groupPerm.PermissionIdentifier, p.resource.ID, resource,
		p.groupRole.RoleIdentifier, p.groupRolePerm.ID, p.groupRolePerm.PermissionIdentifier, p.resource.ID, resource,
		p.directPerm.ID, p.directPerm.PermissionIdentifier, p.resource.ID, resource,
		p.directRole.RoleIdentifier, p.directRolePerm.ID, p.directRolePerm.PermissionIdentifier, p.resource.ID, resource,
		p.emptyDirectRole.RoleIdentifier,
		p.consent.ID, jsonTime(p.consent.CreatedAt), jsonTime(p.consent.UpdatedAt), p.client.ID, user.ID,
		jsonTime(p.consent.GrantedAt), p.client.ClientIdentifier, p.client.ClientIdentifier,
		s.ID, jsonTime(s.CreatedAt), jsonTime(s.UpdatedAt), s.SessionIdentifier, jsonInstant(s.Started), jsonInstant(s.LastAccessed),
		jsonInstant(s.AuthTime), testSessionUserAgent,
		user.ID, p.client.ClientIdentifier,
		p.client.ClientIdentifier, p.client.ClientIdentifier)
}

// The document holds what the admin API reads about the user: attributes, groups with the
// attributes, permissions and roles the user gets through them, the permissions and roles granted
// directly, consents, live sessions with the apps they served, active remembered browsers (five
// display fields only, omitting managementId, in ascending numeric row ID order while the
// management API keeps six-field newest-first order), legal document acceptances and the profile
// picture, each entry as the matching read answers it and every list in id order (#781 decision 3,
// #1116 decision 24, #1170 decisions 6 and 13). It leaves out the user's and the group's
// attributes no app receives (#782 decision 8). Nothing secret comes with them.
func TestAPIUserExport_HoldsWhatTheAdminAPIReadsAboutTheUser(t *testing.T) {
	changeSettings(t, func(settings *record.Settings) {
		settings.RememberBrowserEnabled = true
		settings.RememberBrowserLifetimeDays = 14
	})
	ctx := context.Background()
	adminToken, _ := createAdminClientWithToken(t)
	user, secrets := newExportedUser(t)
	foreignUser, _ := newExportedUser(t)
	p := newExportedUserParts(t, user)

	// Seed four active remembered browsers with creation times deliberately out of insertion order
	// and a tie (row2 and row4), plus expired, invalidated, foreign and deleted rows (#1170
	// decisions 6 and 13).
	// Insertion (ascending numeric ID) order: row1, row2, row3, row4.
	// Management API (created_at DESC, id DESC) order: row1 (3h), row4 (2h, higher ID), row2 (2h, lower ID), row3 (1h).
	// Neither newest-first nor its reverse (row3, row2, row4, row1) matches ascending ID order.
	baseTime := time.Now().UTC().Truncate(time.Second).Add(-10 * time.Hour)
	row1 := seedRememberedBrowserEntry(t, user, "ExportRowOne", "Linux",
		baseTime.Add(3*time.Hour), baseTime.Add(3*time.Hour).Add(20*24*time.Hour),
		sql.NullTime{Time: baseTime.Add(4 * time.Hour), Valid: true},
		user.AuthStateGeneration, user.Level2Generation)
	row2 := seedRememberedBrowserEntry(t, user, "ExportRowTwoTieLow", "macOS",
		baseTime.Add(2*time.Hour), baseTime.Add(2*time.Hour).Add(10*24*time.Hour),
		sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation)
	row3 := seedRememberedBrowserEntry(t, user, "ExportRowThreeOldest", "Windows",
		baseTime.Add(1*time.Hour), baseTime.Add(1*time.Hour).Add(12*24*time.Hour),
		sql.NullTime{Time: baseTime.Add(90 * time.Minute), Valid: true},
		user.AuthStateGeneration, user.Level2Generation)
	row4 := seedRememberedBrowserEntry(t, user, "ExportRowFourTieHigh", "iOS",
		baseTime.Add(2*time.Hour), baseTime.Add(2*time.Hour).Add(11*24*time.Hour),
		sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation)
	require.Less(t, row1.ID, row2.ID)
	require.Less(t, row2.ID, row3.ID)
	require.Less(t, row3.ID, row4.ID)

	// Non-active and foreign rows that must be excluded from both export and management list.
	seedRememberedBrowserEntry(t, user, "ExportExpired", "Linux",
		baseTime, time.Now().UTC().Add(-time.Minute), sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation)
	seedRememberedBrowserEntry(t, user, "ExportStaleAuth", "Linux",
		baseTime.Add(time.Hour), baseTime.Add(10*24*time.Hour), sql.NullTime{},
		user.AuthStateGeneration+1, user.Level2Generation)
	seedRememberedBrowserEntry(t, user, "ExportStaleOTP", "Linux",
		baseTime.Add(time.Hour), baseTime.Add(10*24*time.Hour), sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation+1)
	seedRememberedBrowserEntry(t, foreignUser, "ExportForeign", "macOS",
		baseTime.Add(time.Hour), baseTime.Add(10*24*time.Hour), sql.NullTime{},
		foreignUser.AuthStateGeneration, foreignUser.Level2Generation)
	deletedRow := seedRememberedBrowserEntry(t, user, "ExportDeleted", "Android",
		baseTime.Add(time.Hour), baseTime.Add(10*24*time.Hour), sql.NullTime{},
		user.AuthStateGeneration, user.Level2Generation)
	deletedOK, err := database.DeleteRememberedBrowserByUserIDAndManagementID(ctx, nil, user.ID, deletedRow.ManagementID)
	require.NoError(t, err)
	require.True(t, deletedOK)

	answer := getUserExport(t, adminToken, user.ID, "gzip")

	require.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)
	var document map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(answer.document(t), &document))
	picked := map[string]json.RawMessage{}
	for _, key := range []string{"attributes", "groups", "permissions", "roles", "consents", "sessions", "profilePicture"} {
		picked[key] = document[key]
	}
	got, err := json.Marshal(picked)
	require.NoError(t, err)
	assert.JSONEq(t, expectedExportParts(user, p), string(got))

	// Independently expected 5-field remembered browsers in ascending numeric row ID order
	// (row1's 20-day stored expiry is capped by the 14-day deployment policy).
	var exportedBrowsers []map[string]any
	require.NoError(t, json.Unmarshal(document["rememberedBrowsers"], &exportedBrowsers))
	require.Len(t, exportedBrowsers, 4)
	for _, item := range exportedBrowsers {
		assertExactExportedRememberedBrowserKeys(t, item)
	}
	assert.JSONEq(t, fmt.Sprintf(`[
		{"browserName": "ExportRowOne", "browserOS": "Linux", "createdAt": %s, "lastUsedAt": %s, "expiresAt": %s},
		{"browserName": "ExportRowTwoTieLow", "browserOS": "macOS", "createdAt": %s, "lastUsedAt": null, "expiresAt": %s},
		{"browserName": "ExportRowThreeOldest", "browserOS": "Windows", "createdAt": %s, "lastUsedAt": %s, "expiresAt": %s},
		{"browserName": "ExportRowFourTieHigh", "browserOS": "iOS", "createdAt": %s, "lastUsedAt": null, "expiresAt": %s}
	]`,
		jsonInstant(baseTime.Add(3*time.Hour)), jsonInstant(baseTime.Add(4*time.Hour)), jsonInstant(baseTime.Add(3*time.Hour).Add(14*24*time.Hour)),
		jsonInstant(baseTime.Add(2*time.Hour)), jsonInstant(baseTime.Add(2*time.Hour).Add(10*24*time.Hour)),
		jsonInstant(baseTime.Add(1*time.Hour)), jsonInstant(baseTime.Add(90*time.Minute)), jsonInstant(baseTime.Add(1*time.Hour).Add(12*24*time.Hour)),
		jsonInstant(baseTime.Add(2*time.Hour)), jsonInstant(baseTime.Add(2*time.Hour).Add(11*24*time.Hour)),
	), string(document["rememberedBrowsers"]))

	// Verify the Admin management list endpoint returns the same four active entries in 6-field
	// newest-first then highest-ID order: row1, row4, row2, row3.
	mgmtResp := makeAPIRequest(t, http.MethodGet, fmt.Sprintf("%s/api/v1/admin/users/%d/remembered-browsers", appConfig.AuthServer.BaseURL, user.ID), adminToken, nil)
	defer func() { _ = mgmtResp.Body.Close() }()
	require.Equal(t, http.StatusOK, mgmtResp.StatusCode)
	mgmtItems := decodeRememberedBrowsersWire(t, mgmtResp)
	require.Len(t, mgmtItems, 4)
	for _, item := range mgmtItems {
		assertExactRememberedBrowserKeys(t, item)
	}
	assert.Equal(t, []any{"ExportRowOne", "ExportRowFourTieHigh", "ExportRowTwoTieLow", "ExportRowThreeOldest"},
		[]any{mgmtItems[0]["browserName"], mgmtItems[1]["browserName"], mgmtItems[2]["browserName"], mgmtItems[3]["browserName"]})
	assert.Equal(t, []any{row1.ManagementID, row4.ManagementID, row2.ManagementID, row3.ManagementID},
		[]any{mgmtItems[0]["managementId"], mgmtItems[1]["managementId"], mgmtItems[2]["managementId"], mgmtItems[3]["managementId"]})

	// The acceptances in id order are the order they were made in, so reversed they are the
	// latest first, as the fixture's own expectation reads them.
	var acceptances []api.LegalDocumentAcceptanceResponse
	require.NoError(t, json.Unmarshal(document["legalDocumentAcceptances"], &acceptances))
	require.Len(t, acceptances, 3)
	assert.Less(t, acceptances[0].ID, acceptances[1].ID)
	assert.Less(t, acceptances[1].ID, acceptances[2].ID)
	slices.Reverse(acceptances)
	p.acceptances.assertTheFixturesAcceptances(t, acceptances)

	body := string(answer.document(t))
	for name, secret := range map[string]string{
		"the user's attribute no app receives":  exportedUserNote,
		"the group's attribute no app receives": exportedGroupNote,
		"the client secret":                     p.clientSecret,
		"the client secret, base64":             base64.StdEncoding.EncodeToString([]byte(p.clientSecret)),
		"the password hash":                     secrets.passwordHash,
		"the OTP secret":                        secrets.otpSecret,
		"the recovery code's hash":              secrets.recoveryCodeHash,
		"row1 managementId":                     row1.ManagementID,
		"row2 managementId":                     row2.ManagementID,
		"row3 managementId":                     row3.ManagementID,
		"row4 managementId":                     row4.ManagementID,
		"expired browser label":                 "ExportExpired",
		"stale auth browser label":              "ExportStaleAuth",
		"stale OTP browser label":               "ExportStaleOTP",
		"foreign browser label":                 "ExportForeign",
		"deleted browser label":                 "ExportDeleted",
	} {
		assert.NotContains(t, body, secret, name)
	}
	lowered := strings.ToLower(body)
	for _, key := range []string{"password", "otpsecret", "recoverycode", "verificationcode", "clientsecret", "managementid"} {
		assert.NotContains(t, lowered, key)
	}
}

// exportedRefreshTokens is what newExportedUserRefreshTokens seeds, each row read back from the
// database, since each engine keeps its own time precision, in the order the rows were made, which
// is their id order.
type exportedRefreshTokens struct {
	shop, cli                   *record.Client
	signIn, revokedSignIn       *record.Code
	codeFlow, codeRevoked       *record.RefreshToken
	rotatedOut, rotated, family *record.RefreshToken
	passwordCheckedAt           time.Time
	// codeHashes and the signed refresh tokens are what no entry may carry.
	codeHashes    []string
	signedTokens  []string
	clientSecrets []string
}

// newExportedUserRefreshTokens gives the user five refresh tokens: a live session-bound one from a
// sign-in to the shop, an offline one from a sign-in to the shop whose code is marked revoked, a
// password grant of the command line tool's that was three days ago, rotated once through the token
// endpoint, so its first token is rotated out and its second is issued now, and a password-grant
// token whose own row is live but whose family is recorded as revoked, issued before the row
// recorded when the password was checked.
func newExportedUserRefreshTokens(t *testing.T, user *record.User) exportedRefreshTokens {
	t.Helper()
	ctx := context.Background()
	var r exportedRefreshTokens
	now := time.Now().UTC()
	suffix := strings.ToLower(fake.LetterN(8))

	shopSecret := "export-shop-secret-" + fake.LetterN(12)
	r.shop = &record.Client{
		ClientIdentifier:         "export-shop-" + suffix,
		ClientSecretEncrypted:    []byte(shopSecret),
		Description:              "The shop",
		DisplayName:              "Shop",
		ShowDisplayName:          true,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          record.ACRLevel1,
	}
	require.NoError(t, database.CreateClient(ctx, nil, r.shop))
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, r.shop.ID) })

	newCode := func(revoked bool, ipAddress, userAgent string, authenticatedAt time.Time) *record.Code {
		codeHash := hashutil.HashString("export-authorization-code-" + fake.LetterN(16))
		r.codeHashes = append(r.codeHashes, codeHash)
		code := &record.Code{
			CodeHash: codeHash, ClientID: r.shop.ID, Scope: "openid profile offline_access", State: "a-state",
			Nonce: "a-nonce", RedirectURI: "https://shop.example.com/callback", UserID: user.ID,
			IPAddress: ipAddress, UserAgent: userAgent, ResponseMode: "query", AuthenticatedAt: authenticatedAt,
			SessionIdentifier: fake.UUID(), ACRLevel: record.ACRLevel1, AuthMethods: "pwd", Used: true, Revoked: revoked,
			AuthStateGeneration: user.AuthStateGeneration,
		}
		require.NoError(t, database.CreateCode(ctx, nil, code))
		stored, err := database.GetCodeByID(ctx, nil, code.ID)
		require.NoError(t, err)
		require.Equal(t, revoked, stored.Revoked)
		return stored
	}
	readBack := func(jti string) *record.RefreshToken {
		row, err := database.GetRefreshTokenByJTI(ctx, nil, jti)
		require.NoError(t, err)
		require.NotNil(t, row, "no row for %s", jti)
		return row
	}
	at := func(instant time.Time) sql.NullTime { return sql.NullTime{Time: instant, Valid: true} }

	r.signIn = newCode(false, "203.0.113.7", "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0", now.Add(-2*time.Hour).Truncate(time.Second))
	jti := fake.UUID()
	require.NoError(t, database.CreateRefreshToken(ctx, nil, &record.RefreshToken{
		CodeID: sql.NullInt64{Int64: r.signIn.ID, Valid: true}, RefreshTokenJTI: jti, FirstRefreshTokenJTI: jti,
		SessionIdentifier: r.signIn.SessionIdentifier, RefreshTokenType: "Refresh", Scope: "openid profile",
		IssuedAt: at(now.Add(-2 * time.Hour)), ExpiresAt: at(now.Add(2 * time.Hour)),
		AuthStateGeneration: user.AuthStateGeneration,
	}))
	r.codeFlow = readBack(jti)

	r.revokedSignIn = newCode(true, "198.51.100.4", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)", now.Add(-48*time.Hour).Truncate(time.Second))
	jti = fake.UUID()
	require.NoError(t, database.CreateRefreshToken(ctx, nil, &record.RefreshToken{
		CodeID: sql.NullInt64{Int64: r.revokedSignIn.ID, Valid: true}, RefreshTokenJTI: jti, FirstRefreshTokenJTI: jti,
		RefreshTokenType: "Offline", Scope: "openid offline_access",
		IssuedAt: at(now.Add(-48 * time.Hour)), ExpiresAt: at(now.Add(24 * time.Hour)), MaxLifetime: at(now.Add(300 * 24 * time.Hour)),
		AuthStateGeneration: user.AuthStateGeneration,
	}))
	r.codeRevoked = readBack(jti)

	// The password grant, through the token endpoint's own rotation.
	changeSettings(t, func(settings *record.Settings) { settings.ResourceOwnerPasswordCredentialsEnabled = true })
	cliSecret := fake.Password(32)
	r.cli = createROPCClient(t, cliSecret, false)
	t.Cleanup(func() { _ = database.DeleteClient(context.Background(), nil, r.cli.ID) })
	f := ropcAuthTimeFixture{client: r.cli, clientSecret: cliSecret, user: user,
		httpClient: createHTTPClient(t), tokenURL: appConfig.AuthServer.BaseURL + "/auth/token/"}
	r.passwordCheckedAt = now.Add(-72 * time.Hour).Truncate(time.Second)
	first := issueROPCRefreshToken(t, f, at(r.passwordCheckedAt))
	status, refreshed := f.refresh(t, first)
	require.Equal(t, http.StatusOK, status, "the rotation: %v", refreshed)
	second, ok := refreshed["refresh_token"].(string)
	require.True(t, ok, "no refresh token: %v", refreshed)
	r.rotatedOut, r.rotated = tokenRow(t, first), tokenRow(t, second)
	require.True(t, r.rotatedOut.Revoked, "rotation revokes the parent's row")

	jti = fake.UUID()
	require.NoError(t, database.CreateRefreshToken(ctx, nil, &record.RefreshToken{
		UserID: sql.NullInt64{Int64: user.ID, Valid: true}, ClientID: sql.NullInt64{Int64: r.cli.ID, Valid: true},
		RefreshTokenJTI: jti, FirstRefreshTokenJTI: jti, RefreshTokenType: "Offline", Scope: "openid",
		IssuedAt: at(now.Add(-time.Hour)), ExpiresAt: at(now.Add(time.Hour)), MaxLifetime: at(now.Add(24 * time.Hour)),
		AuthStateGeneration: user.AuthStateGeneration,
	}))
	recorded, err := database.RecordRefreshTokenFamilyRevoked(ctx, nil, jti, "replay")
	require.NoError(t, err)
	require.True(t, recorded)
	r.family = readBack(jti)
	require.False(t, r.family.Revoked, "only the family is marked")

	r.signedTokens = []string{first, second}
	r.clientSecrets = []string{shopSecret, cliSecret}
	return r
}

// expectedExportRefreshTokens is the document's refreshTokens for the seeded tokens, written out by
// hand from decision 4, in id order.
func expectedExportRefreshTokens(r exportedRefreshTokens) string {
	return fmt.Sprintf(`[
		{"clientIdentifier": %q, "clientName": "Shop", "clientNameUnverified": false, "scope": "openid profile",
			"type": "Refresh", "issuedAt": %s, "expiresAt": %s, "maxLifetime": null, "sessionIdentifier": %q,
			"jti": %q, "revoked": false, "ipAddress": "203.0.113.7",
			"userAgent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0", "authenticatedAt": %s},
		{"clientIdentifier": %q, "clientName": "Shop", "clientNameUnverified": false, "scope": "openid offline_access",
			"type": "Offline", "issuedAt": %s, "expiresAt": %s, "maxLifetime": %s, "sessionIdentifier": "",
			"jti": %q, "revoked": true, "ipAddress": "198.51.100.4",
			"userAgent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)", "authenticatedAt": %s},
		{"clientIdentifier": %q, "clientName": %q, "clientNameUnverified": false, "scope": "openid",
			"type": "Offline", "issuedAt": %s, "expiresAt": %s, "maxLifetime": %s, "sessionIdentifier": "",
			"jti": %q, "revoked": true, "ipAddress": "", "userAgent": "", "authenticatedAt": %s},
		{"clientIdentifier": %q, "clientName": %q, "clientNameUnverified": false, "scope": "openid",
			"type": "Offline", "issuedAt": %s, "expiresAt": %s, "maxLifetime": %s, "sessionIdentifier": "",
			"jti": %q, "revoked": false, "ipAddress": "", "userAgent": "", "authenticatedAt": %s},
		{"clientIdentifier": %q, "clientName": %q, "clientNameUnverified": false, "scope": "openid",
			"type": "Offline", "issuedAt": %s, "expiresAt": %s, "maxLifetime": %s, "sessionIdentifier": "",
			"jti": %q, "revoked": true, "ipAddress": "", "userAgent": "", "authenticatedAt": null}
	]`,
		r.shop.ClientIdentifier, jsonTime(r.codeFlow.IssuedAt), jsonTime(r.codeFlow.ExpiresAt), r.signIn.SessionIdentifier,
		r.codeFlow.RefreshTokenJTI, jsonInstant(r.signIn.AuthenticatedAt),
		r.shop.ClientIdentifier, jsonTime(r.codeRevoked.IssuedAt), jsonTime(r.codeRevoked.ExpiresAt), jsonTime(r.codeRevoked.MaxLifetime),
		r.codeRevoked.RefreshTokenJTI, jsonInstant(r.revokedSignIn.AuthenticatedAt),
		r.cli.ClientIdentifier, r.cli.ClientIdentifier, jsonTime(r.rotatedOut.IssuedAt), jsonTime(r.rotatedOut.ExpiresAt),
		jsonTime(r.rotatedOut.MaxLifetime), r.rotatedOut.RefreshTokenJTI, jsonInstant(r.passwordCheckedAt),
		r.cli.ClientIdentifier, r.cli.ClientIdentifier, jsonTime(r.rotated.IssuedAt), jsonTime(r.rotated.ExpiresAt),
		jsonTime(r.rotated.MaxLifetime), r.rotated.RefreshTokenJTI, jsonInstant(r.passwordCheckedAt),
		r.cli.ClientIdentifier, r.cli.ClientIdentifier, jsonTime(r.family.IssuedAt), jsonTime(r.family.ExpiresAt),
		jsonTime(r.family.MaxLifetime), r.family.RefreshTokenJTI)
}

// The document lists every refresh token the auth server holds for the user, a code flow's and a
// password grant's, rotated-out and revoked ones included, in id order (#781 decision 4). A token
// is revoked when its own row, its code or its family is marked revoked. A code-flow token carries
// its sign-in's address, browser and time from its code; a password-grant token has no address or
// browser, and its sign-in time is when the password was checked, which rotation keeps, so the
// rotated token's differs from its issue time. Neither a code's hash nor a refresh token itself
// is in the document, since neither is part of an entry, and the token is never stored.
func TestAPIUserExport_ListsEveryRefreshToken(t *testing.T) {
	adminToken, _ := createAdminClientWithToken(t)
	user, _ := newExportedUser(t)
	// Password-grant refresh tokens cannot rotate while the user has an authenticator.
	user.OTPEnabled = false
	require.NoError(t, database.UpdateUser(context.Background(), nil, user))
	r := newExportedUserRefreshTokens(t, user)

	answer := getUserExport(t, adminToken, user.ID, "gzip")

	require.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)
	var document map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(answer.document(t), &document))
	assert.JSONEq(t, expectedExportRefreshTokens(r), string(document["refreshTokens"]))

	var tokens []api.UserExportRefreshTokenResponse
	require.NoError(t, json.Unmarshal(document["refreshTokens"], &tokens))
	require.Len(t, tokens, 5)
	require.NotNil(t, tokens[3].AuthenticatedAt)
	require.NotNil(t, tokens[3].IssuedAt)
	assert.Greater(t, tokens[3].IssuedAt.Sub(*tokens[3].AuthenticatedAt), 71*time.Hour,
		"the rotated token was issued now, three days after the password was checked")

	body := string(answer.document(t))
	secrets := append(slices.Clone(r.codeHashes), r.signedTokens...)
	secrets = append(secrets, r.clientSecrets...)
	for _, secret := range secrets {
		assert.NotContains(t, body, secret)
	}
}

// storedAuditRow waits for the audit row about or by the user that the request named requestID
// wrote, of the event given, and answers it as stored.
func storedAuditRow(t *testing.T, userID int64, event, requestID string) record.AuditLog {
	t.Helper()
	var found record.AuditLog
	require.Eventually(t, func() bool {
		rows, err := database.GetAuditLogsByUserID(context.Background(), nil, userID)
		require.NoError(t, err)
		for _, row := range rows {
			if row.AuditEvent == event && row.RequestID == requestID {
				found = row
				return true
			}
		}
		return false
	}, afterResponseWait, 100*time.Millisecond, "the %s row of request %s", event, requestID)
	return found
}

// enableUser enables the user through the admin API with the token given, which writes
// updated_user_details about them, and answers that row as stored.
func enableUser(t *testing.T, accessToken string, userID int64) record.AuditLog {
	t.Helper()
	resp, requestID := sendAdmin(t, accessToken, http.MethodPut, fmt.Sprintf("/api/v1/admin/users/%d/enabled", userID),
		map[string]any{"enabled": true})
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return storedAuditRow(t, userID, audit.EventUpdatedUserDetails, requestID)
}

// expectedAuditEvent is one entry of auditEvents: the stored row's id, time, event and request id,
// and the details, user columns and actedByAdministrator written out by hand.
func expectedAuditEvent(row record.AuditLog, details, userID, loggedInUserID string, actedByAdministrator bool) string {
	return fmt.Sprintf(`{"id": %d, "createdAt": %s, "auditEvent": %q, "details": %q, "requestId": %q,
		"userId": %s, "loggedInUserId": %s, "actedByAdministrator": %t}`,
		row.ID, jsonInstant(row.CreatedAt), row.AuditEvent, details, row.RequestID, userID, loggedInUserID, actedByAdministrator)
}

// exportedAuditEvents is the auditEvents of an export, as the raw entries.
func exportedAuditEvents(t *testing.T, answer exportAnswer) []json.RawMessage {
	t.Helper()
	require.Equal(t, http.StatusOK, answer.status, "%s", answer.raw)
	var document struct {
		AuditEvents []json.RawMessage `json:"auditEvents"`
	}
	require.NoError(t, json.Unmarshal(answer.document(t), &document))
	return document.AuditEvents
}

// The document lists every audit event about the user or made by them, in id order, each the audit
// log's entry plus actedByAdministrator (#781 decisions 2 and 3). An administrator's change to the
// user, made with their own token, says an administrator acted, without the administrator's id or
// subject; a change by a client credentials token keeps the client, which is no person; and a
// sign-in on a browser that still carried another user's session no longer names that user. The
// administrator's own export keeps whom they acted on, and the user's next export lists the export
// itself as an administrator's action (decision 8).
func TestAPIUserExport_ListsTheAuditEventsWithoutTheAdministratorsWhoActed(t *testing.T) {
	requireDatabaseAuditLogs(t)
	ctx := context.Background()
	user, _ := newExportedUser(t)
	adminToken, adminClient := createAdminClientWithToken(t)
	token, administrator := createUserAccessTokenWithScope(t, "openid authserver:manage-users authserver:manage-settings")

	byAdministrator := enableUser(t, token, user.ID)
	byClient := enableUser(t, adminToken, user.ID)
	// As the sign-in writes it, when the browser still carried the administrator's session (#133).
	sharedBrowser := &record.AuditLog{
		AuditEvent: audit.EventCrossUserSessionReplaced,
		RequestID:  "export-" + fake.LetterN(12),
		Details: fmt.Sprintf(`{"client_id":%d,"previous_session_identifier":"sid-of-the-other-user","previous_user_id":%d,"user_id":%d}`,
			adminClient.ID, administrator.ID, user.ID),
		UserID: sql.NullInt64{Int64: user.ID, Valid: true},
	}
	require.NoError(t, database.CreateAuditLog(ctx, nil, sharedBrowser))
	sharedBrowserRow := storedAuditRow(t, user.ID, audit.EventCrossUserSessionReplaced, sharedBrowser.RequestID)

	// The administrator exports the user.
	answer := getUserExport(t, token, user.ID, "gzip")
	listed, err := json.Marshal(exportedAuditEvents(t, answer))
	require.NoError(t, err)

	userID := fmt.Sprint(user.ID)
	assert.JSONEq(t, "["+strings.Join([]string{
		expectedAuditEvent(byAdministrator, fmt.Sprintf(`{"user_id":%d}`, user.ID), userID, "null", true),
		expectedAuditEvent(byClient, fmt.Sprintf(`{"logged_in_user":%q,"user_id":%d}`, adminClient.ClientIdentifier, user.ID),
			userID, "null", false),
		expectedAuditEvent(sharedBrowserRow, fmt.Sprintf(`{"client_id":%d,"previous_session_identifier":"sid-of-the-other-user","user_id":%d}`,
			adminClient.ID, user.ID), userID, "null", false),
	}, ",")+"]", string(listed))
	assert.NotContains(t, string(answer.document(t)), administrator.Subject, "the administrator is named nowhere")

	// The export is recorded under both people.
	var exportRows []record.AuditLog
	require.Eventually(t, func() bool {
		exportRows = exportEvents(t, user.ID)
		return len(exportRows) == 1
	}, afterResponseWait, 100*time.Millisecond, "one exported_user_data about the user")
	exported := exportRows[0]

	// The administrator's own export keeps whom they acted on, and who they are.
	administratorID := fmt.Sprint(administrator.ID)
	ownEvents := map[int64]json.RawMessage{}
	for _, e := range exportedAuditEvents(t, getUserExport(t, adminToken, administrator.ID, "")) {
		var entry struct {
			ID int64 `json:"id"`
		}
		require.NoError(t, json.Unmarshal(e, &entry))
		ownEvents[entry.ID] = e
	}
	assert.JSONEq(t, expectedAuditEvent(byAdministrator, fmt.Sprintf(`{"logged_in_user":%q,"user_id":%d}`, administrator.Subject, user.ID),
		userID, administratorID, false), string(ownEvents[byAdministrator.ID]))
	assert.JSONEq(t, expectedAuditEvent(exported, fmt.Sprintf(`{"logged_in_user":%q,"user_id":%d}`, administrator.Subject, user.ID),
		userID, administratorID, false), string(ownEvents[exported.ID]))
	assert.NotContains(t, ownEvents, byClient.ID, "a change to another user by a client is not the administrator's")

	// The user's next export lists the export as an administrator's.
	events := exportedAuditEvents(t, getUserExport(t, adminToken, user.ID, ""))
	require.Len(t, events, 4)
	assert.JSONEq(t, expectedAuditEvent(exported, fmt.Sprintf(`{"user_id":%d}`, user.ID), userID, "null", true), string(events[3]))
}
