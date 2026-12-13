package apihandlers

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GET /api/v1/admin/users/{id}/export answers one user's data as one JSON document, without the
// attributes no app receives (#782 decision 8), named for download, gzip-compressed for a caller that accepts it, with five minutes to send it,
// and records exported_user_data once the answer is written (#781 decisions 3, 5, 6 and 8). The
// scope rule, decision 1, is the route's middleware, held by the integration tier.

// userExportStore is the endpoint's port, implemented directly: one user's rows as the database
// answers them, in the order given, which is not id order, and the read that fails, if any.
type userExportStore struct {
	users              map[int64]*record.User
	attributes         []record.UserAttribute
	groups             []record.Group
	groupAttributes    map[int64][]record.GroupAttribute
	groupPermissions   map[int64][]record.Permission
	groupRoles         map[int64][]record.GroupRole
	memberCounts       map[int64]int
	clientMemberCounts map[int64]int
	permissions        []record.Permission
	userRoles          []record.UserRole
	roles              map[int64]record.Role
	rolePermissions    map[int64][]record.Permission
	resources          map[int64]record.Resource
	consents           []record.UserConsent
	clients            map[int64]record.Client
	sessions           []record.UserSession
	sessionClients     map[int64][]record.UserSessionClient
	acceptances        []record.LegalDocumentAcceptance
	legalDocuments     []record.LegalDocument
	legalVersions      map[int64]record.LegalDocumentVersion
	picture            *record.UserProfilePicture
	refreshTokens      []record.RefreshToken
	codes              map[int64]record.Code
	revokedFamilies    map[string]bool
	auditLogs          []record.AuditLog
	settings           *record.Settings
	rememberedBrowsers []record.RememberedBrowser

	// failing names the one read that answers err; "" for none, "*" for every read.
	failing string
	err     error
	// reads is the user id each read about the user was given, by the read's name.
	reads map[string][]int64
}

func (d *userExportStore) read(name string, userID int64) error {
	if d.reads == nil {
		d.reads = map[string][]int64{}
	}
	d.reads[name] = append(d.reads[name], userID)
	if d.failing == name || d.failing == "*" {
		return d.err
	}
	return nil
}

func (d *userExportStore) GetUserByID(_ context.Context, _ *sql.Tx, userID int64) (*record.User, error) {
	if err := d.read("GetUserByID", userID); err != nil {
		return nil, err
	}
	user, ok := d.users[userID]
	if !ok {
		return nil, nil
	}
	copied := *user
	return &copied, nil
}

func (d *userExportStore) GetUserAttributesByUserID(_ context.Context, _ *sql.Tx, userID int64) ([]record.UserAttribute, error) {
	if err := d.read("GetUserAttributesByUserID", userID); err != nil {
		return nil, err
	}
	return slices.Clone(d.attributes), nil
}

func (d *userExportStore) UserLoadGroups(_ context.Context, _ *sql.Tx, user *record.User) error {
	if err := d.read("UserLoadGroups", user.ID); err != nil {
		return err
	}
	user.Groups = slices.Clone(d.groups)
	return nil
}

func (d *userExportStore) CountGroupMembers(_ context.Context, _ *sql.Tx, groupID int64) (int, error) {
	if err := d.read("CountGroupMembers", 0); err != nil {
		return 0, err
	}
	return d.memberCounts[groupID], nil
}

func (d *userExportStore) CountGroupClientMembersByGroupIDs(_ context.Context, _ *sql.Tx, groupIDs []int64) (map[int64]int, error) {
	if err := d.read("CountGroupClientMembersByGroupIDs", 0); err != nil {
		return nil, err
	}
	counts := make(map[int64]int, len(groupIDs))
	for _, groupID := range groupIDs {
		if count := d.clientMemberCounts[groupID]; count > 0 {
			counts[groupID] = count
		}
	}
	return counts, nil
}

func (d *userExportStore) GetGroupAttributesByGroupID(_ context.Context, _ *sql.Tx, groupID int64) ([]record.GroupAttribute, error) {
	if err := d.read("GetGroupAttributesByGroupID", 0); err != nil {
		return nil, err
	}
	return slices.Clone(d.groupAttributes[groupID]), nil
}

func (d *userExportStore) GroupLoadPermissions(_ context.Context, _ *sql.Tx, group *record.Group) error {
	if err := d.read("GroupLoadPermissions", 0); err != nil {
		return err
	}
	group.Permissions = slices.Clone(d.groupPermissions[group.ID])
	return nil
}

func (d *userExportStore) GetGroupRolesByGroupIDs(_ context.Context, _ *sql.Tx, groupIDs []int64) ([]record.GroupRole, error) {
	if err := d.read("GetGroupRolesByGroupIDs", 0); err != nil {
		return nil, err
	}
	var result []record.GroupRole
	for _, groupID := range groupIDs {
		result = append(result, d.groupRoles[groupID]...)
	}
	return result, nil
}

func (d *userExportStore) UserLoadPermissions(_ context.Context, _ *sql.Tx, user *record.User) error {
	if err := d.read("UserLoadPermissions", user.ID); err != nil {
		return err
	}
	user.Permissions = slices.Clone(d.permissions)
	return nil
}

func (d *userExportStore) GetUserRolesByUserID(_ context.Context, _ *sql.Tx, userID int64) ([]record.UserRole, error) {
	if err := d.read("GetUserRolesByUserID", userID); err != nil {
		return nil, err
	}
	return slices.Clone(d.userRoles), nil
}

func (d *userExportStore) GetRolesByIDs(_ context.Context, _ *sql.Tx, roleIDs []int64) ([]record.Role, error) {
	if err := d.read("GetRolesByIDs", 0); err != nil {
		return nil, err
	}
	result := make([]record.Role, 0, len(roleIDs))
	for _, id := range roleIDs {
		if role, ok := d.roles[id]; ok {
			result = append(result, role)
		}
	}
	return result, nil
}

func (d *userExportStore) RolesLoadPermissions(_ context.Context, _ *sql.Tx, roles []record.Role) error {
	if err := d.read("RolesLoadPermissions", 0); err != nil {
		return err
	}
	for i := range roles {
		roles[i].Permissions = slices.Clone(d.rolePermissions[roles[i].ID])
	}
	return nil
}

func (d *userExportStore) GetResourceByID(_ context.Context, _ *sql.Tx, resourceID int64) (*record.Resource, error) {
	if err := d.read("GetResourceByID", 0); err != nil {
		return nil, err
	}
	resource, ok := d.resources[resourceID]
	if !ok {
		return nil, nil
	}
	return &resource, nil
}

func (d *userExportStore) GetConsentsByUserID(_ context.Context, _ *sql.Tx, userID int64) ([]record.UserConsent, error) {
	if err := d.read("GetConsentsByUserID", userID); err != nil {
		return nil, err
	}
	return slices.Clone(d.consents), nil
}

func (d *userExportStore) UserConsentsLoadClients(_ context.Context, _ *sql.Tx, userConsents []record.UserConsent) error {
	if err := d.read("UserConsentsLoadClients", 0); err != nil {
		return err
	}
	for i := range userConsents {
		userConsents[i].Client = d.clients[userConsents[i].ClientID]
	}
	return nil
}

func (d *userExportStore) GetUserSessionsByUserID(_ context.Context, _ *sql.Tx, userID int64) ([]record.UserSession, error) {
	if err := d.read("GetUserSessionsByUserID", userID); err != nil {
		return nil, err
	}
	return slices.Clone(d.sessions), nil
}

func (d *userExportStore) UserSessionsLoadClients(_ context.Context, _ *sql.Tx, userSessions []record.UserSession) error {
	if err := d.read("UserSessionsLoadClients", 0); err != nil {
		return err
	}
	for i := range userSessions {
		userSessions[i].Clients = slices.Clone(d.sessionClients[userSessions[i].ID])
	}
	return nil
}

func (d *userExportStore) GetClientsByIDs(_ context.Context, _ *sql.Tx, clientIDs []int64) ([]record.Client, error) {
	if err := d.read("GetClientsByIDs", 0); err != nil {
		return nil, err
	}
	clients := make([]record.Client, 0, len(clientIDs))
	for _, id := range clientIDs {
		if client, ok := d.clients[id]; ok {
			clients = append(clients, client)
		}
	}
	return clients, nil
}

func (d *userExportStore) GetLegalDocumentAcceptancesByUserID(_ context.Context, _ *sql.Tx, userID int64) ([]record.LegalDocumentAcceptance, error) {
	if err := d.read("GetLegalDocumentAcceptancesByUserID", userID); err != nil {
		return nil, err
	}
	return slices.Clone(d.acceptances), nil
}

func (d *userExportStore) GetAllLegalDocuments(_ context.Context, _ *sql.Tx) ([]record.LegalDocument, error) {
	if err := d.read("GetAllLegalDocuments", 0); err != nil {
		return nil, err
	}
	return slices.Clone(d.legalDocuments), nil
}

func (d *userExportStore) GetLegalDocumentVersionsByIDs(_ context.Context, _ *sql.Tx, versionIDs []int64) ([]record.LegalDocumentVersion, error) {
	if err := d.read("GetLegalDocumentVersionsByIDs", 0); err != nil {
		return nil, err
	}
	versions := make([]record.LegalDocumentVersion, 0, len(versionIDs))
	for _, id := range versionIDs {
		if version, ok := d.legalVersions[id]; ok {
			versions = append(versions, version)
		}
	}
	return versions, nil
}

func (d *userExportStore) GetUserProfilePictureByUserID(_ context.Context, _ *sql.Tx, userID int64) (*record.UserProfilePicture, error) {
	if err := d.read("GetUserProfilePictureByUserID", userID); err != nil {
		return nil, err
	}
	return d.picture, nil
}

func (d *userExportStore) GetRefreshTokensByUserID(_ context.Context, _ *sql.Tx, userID int64) ([]*record.RefreshToken, error) {
	if err := d.read("GetRefreshTokensByUserID", userID); err != nil {
		return nil, err
	}
	tokens := make([]*record.RefreshToken, 0, len(d.refreshTokens))
	for i := range d.refreshTokens {
		copied := d.refreshTokens[i]
		tokens = append(tokens, &copied)
	}
	return tokens, nil
}

func (d *userExportStore) GetCodeByID(_ context.Context, _ *sql.Tx, codeID int64) (*record.Code, error) {
	if err := d.read("GetCodeByID", codeID); err != nil {
		return nil, err
	}
	code, ok := d.codes[codeID]
	if !ok {
		return nil, nil
	}
	return &code, nil
}

func (d *userExportStore) IsRefreshTokenFamilyRevoked(_ context.Context, _ *sql.Tx, firstRefreshTokenJTI string) (bool, error) {
	if err := d.read("IsRefreshTokenFamilyRevoked", 0); err != nil {
		return false, err
	}
	return d.revokedFamilies[firstRefreshTokenJTI], nil
}

func (d *userExportStore) GetAuditLogsByUserID(_ context.Context, _ *sql.Tx, userID int64) ([]record.AuditLog, error) {
	if err := d.read("GetAuditLogsByUserID", userID); err != nil {
		return nil, err
	}
	return slices.Clone(d.auditLogs), nil
}

func (d *userExportStore) RunInTransaction(_ context.Context, fn func(tx *sql.Tx) error) error {
	if err := d.read("RunInTransaction", 0); err != nil {
		return err
	}
	return fn(new(sql.Tx))
}

func (d *userExportStore) GetUserByIDForUpdate(_ context.Context, tx *sql.Tx, userID int64) (*record.User, error) {
	if tx == nil {
		return nil, errs.New("GetUserByIDForUpdate requires a transaction")
	}
	if err := d.read("GetUserByIDForUpdate", userID); err != nil {
		return nil, err
	}
	user, ok := d.users[userID]
	if !ok {
		return nil, nil
	}
	copied := *user
	return &copied, nil
}

func (d *userExportStore) GetSettingsByIDForShare(_ context.Context, tx *sql.Tx, settingsID int64) (*record.Settings, error) {
	if tx == nil {
		return nil, errs.New("GetSettingsByIDForShare requires a transaction")
	}
	if err := d.read("GetSettingsByIDForShare", settingsID); err != nil {
		return nil, err
	}
	if d.settings == nil || d.settings.ID != settingsID {
		return nil, nil
	}
	copied := *d.settings
	return &copied, nil
}

func (d *userExportStore) GetRememberedBrowsersByUserIDForUpdate(_ context.Context, tx *sql.Tx, userID int64) ([]record.RememberedBrowser, error) {
	if tx == nil {
		return nil, errs.New("GetRememberedBrowsersByUserIDForUpdate requires a transaction")
	}
	if err := d.read("GetRememberedBrowsersByUserIDForUpdate", userID); err != nil {
		return nil, err
	}
	return slices.Clone(d.rememberedBrowsers), nil
}

// exportAudit records each event the handler logs, with what the response held at that moment.
type exportAudit struct {
	recorder *httptest.ResponseRecorder
	events   []exportAuditEvent
}

type exportAuditEvent struct {
	event   string
	details map[string]interface{}
	// bodyWritten is how many bytes of the answer were written when the event was logged.
	bodyWritten int
}

func (a *exportAudit) Log(_ context.Context, auditEvent string, details map[string]interface{}) {
	a.events = append(a.events, exportAuditEvent{event: auditEvent, details: details, bodyWritten: a.recorder.Body.Len()})
}

// deadlineRecorder is a response recorder that, like a real connection, takes a write deadline.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (d *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	d.deadlines = append(d.deadlines, deadline)
	return nil
}

func exportFixtureUser() *record.User {
	return &record.User{
		ID:            42,
		CreatedAt:     sql.NullTime{Time: time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC), Valid: true},
		Enabled:       true,
		Subject:       "7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b",
		GivenName:     "Ana",
		FamilyName:    "Silva",
		Email:         "ana.silva@example.com",
		EmailVerified: true,
		PasswordHash:  "$2a$10$theseededpasswordhashofana",
		// The OTP seed, encrypted at rest: never part of the document.
		OTPSecretEncrypted: []byte("the-seeded-otp-secret"),
		OTPEnabled:         true,
	}
}

// exportFixtureDocument is the document for exportFixtureUser, exportedAt aside, written out by
// hand from decision 3. The digest is `printf '%s' ana.silva@example.com | sha256sum`.
const exportFixtureDocument = `{
	"formatVersion": 1,
	"issuer": "https://auth.example.com",
	"identifiers": {
		"id": 42,
		"subject": "7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b",
		"email": "ana.silva@example.com",
		"emailDigest": "7bda2560ce1bf126ff5df73ed84b6c9f8dd6064e33fc273eb05b7761e31c2b86"
	},
	"user": {
		"id": 42, "createdAt": "2025-01-02T03:04:05Z", "updatedAt": null, "enabled": true,
		"subject": "7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b", "username": "", "givenName": "Ana",
		"middleName": "", "familyName": "Silva", "nickname": "", "website": "", "gender": "",
		"email": "ana.silva@example.com", "emailVerified": true, "pendingEmail": "", "zoneInfoCountryName": "",
		"zoneInfo": "", "locale": "", "pageLanguage": "", "birthDate": null,
		"phoneNumberCountryUniqueId": "", "phoneNumberCountryCallingCode": "", "phoneNumber": "",
		"phoneNumberVerified": false, "addressLine1": "", "addressLine2": "", "addressLocality": "",
		"addressRegion": "", "addressPostalCode": "", "addressCountry": "", "otpEnabled": true,
		"otpAuthenticatorDisabled": false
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
	"profilePicture": null,
	"auditEvents": []
}`

// exportRequest is the export of the user id with a manage token whose sub is the caller an audit
// row names, the settings the issuer is read from, and the Accept-Encoding given, if any.
func exportRequest(id string, acceptEncoding ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/"+id+"/export", nil)
	for _, value := range acceptEncoding {
		r.Header.Add("Accept-Encoding", value)
	}
	r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{
		ID:                              1,
		Issuer:                          "https://auth.example.com",
		UserSessionIdleTimeoutInSeconds: 7200,
		UserSessionMaxLifetimeInSeconds: 86400,
		RememberBrowserEnabled:          true,
		RememberBrowserLifetimeDays:     30,
	}))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": "the-administrator"})
	return withPathValue(r, "id", id)
}

func serveExport(t *testing.T, database *userExportStore, r *http.Request) (*deadlineRecorder, *exportAudit) {
	t.Helper()
	rr := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	auditLogger := &exportAudit{recorder: rr.ResponseRecorder}
	HandleUserExportGet(database, auditLogger, "https://auth.example.com").ServeHTTP(rr, r)
	return rr, auditLogger
}

// exportDatabase holds the fixture user and nothing else about them.
func exportDatabase() *userExportStore {
	return &userExportStore{
		users: map[int64]*record.User{42: exportFixtureUser()},
		settings: &record.Settings{
			ID:                          1,
			Issuer:                      "https://auth.example.com",
			RememberBrowserEnabled:      true,
			RememberBrowserLifetimeDays: 30,
		},
	}
}

// assertTheFixtureDocument holds a plain JSON body to the fixture's document, and exportedAt to an
// instant inside the request, in UTC. It answers that instant.
func assertTheFixtureDocument(t *testing.T, body []byte, before, after time.Time) time.Time {
	t.Helper()
	var parts map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &parts), "%q", body)

	var exportedAt time.Time
	require.NoError(t, json.Unmarshal(parts["exportedAt"], &exportedAt))
	assert.True(t, strings.HasSuffix(string(parts["exportedAt"]), `Z"`), "exportedAt in UTC: %s", parts["exportedAt"])
	// exportedAt was serialized to RFC3339 and lost its monotonic clock reading; allow up to a
	// minute of wall-clock step either way (#872).
	assert.False(t, exportedAt.Before(before.Truncate(time.Second).Add(-time.Minute)) || exportedAt.After(after.Add(time.Minute)),
		"exportedAt %v is not within a minute of the request", exportedAt)

	delete(parts, "exportedAt")
	rest, err := json.Marshal(parts)
	require.NoError(t, err)
	assert.JSONEq(t, exportFixtureDocument, string(rest))
	return exportedAt
}

func TestHandleUserExportGet_AnswersTheDocumentAsAFileToSave(t *testing.T) {
	database := exportDatabase()
	before := time.Now()

	rr, _ := serveExport(t, database, exportRequest("42"))

	after := time.Now()
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, []int64{42}, database.reads["GetUserByID"])
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
	assert.Empty(t, rr.Header().Get("Content-Encoding"), "a caller that names no encoding gets plain JSON")
	assert.Equal(t, []string{"Accept-Encoding"}, rr.Header().Values("Vary"))

	exportedAt := assertTheFixtureDocument(t, rr.Body.Bytes(), before, after)
	assert.Equal(t, `attachment; filename="user-42-`+exportedAt.UTC().Format("2006-01-02")+`.json"`,
		rr.Header().Get("Content-Disposition"))
}

// Nothing secret is in the answer: the user's password hash and OTP seed are seeded, and the raw
// body holds neither.
func TestHandleUserExportGet_TheAnswerHoldsNoSecret(t *testing.T) {
	rr, _ := serveExport(t, exportDatabase(), exportRequest("42"))

	require.Equal(t, http.StatusOK, rr.Code)
	assert.NotContains(t, rr.Body.String(), "$2a$10$theseededpasswordhashofana")
	assert.NotContains(t, rr.Body.String(), "the-seeded-otp-secret")
}

// The 200 is gzip-compressed when the request's Accept-Encoding allows gzip, and plain JSON
// otherwise (decision 5), read as RFC 9110 section 12.5.3 reads the field: a coding with q=0 is not
// acceptable, "*" stands for any coding the field does not name, and section 8.4.1.3's x-gzip is
// gzip.
func TestHandleUserExportGet_GzipWhenTheCallerAcceptsIt(t *testing.T) {
	for _, c := range []struct {
		name           string
		acceptEncoding []string
		gzip           bool
	}{
		{"no field", nil, false},
		{"gzip", []string{"gzip"}, true},
		{"the field Go's client sends", []string{"gzip, deflate, br"}, true},
		{"gzip in capitals", []string{"GZIP"}, true},
		{"x-gzip", []string{"x-gzip"}, true},
		{"gzip with a weight", []string{"br;q=1.0, gzip;q=0.5"}, true},
		{"gzip with a spaced weight", []string{"gzip ; q=0.8"}, true},
		{"gzip refused", []string{"gzip;q=0"}, false},
		{"gzip refused with three decimals", []string{"gzip;q=0.000"}, false},
		{"any coding", []string{"*"}, true},
		{"any coding refused", []string{"*;q=0"}, false},
		{"gzip refused beside any coding", []string{"*, gzip;q=0"}, false},
		{"any coding refused beside gzip", []string{"gzip, *;q=0"}, true},
		{"identity alone", []string{"identity"}, false},
		{"another coding", []string{"br, deflate"}, false},
		{"empty", []string{""}, false},
		{"gzip on a second field line", []string{"br", "gzip"}, true},
		{"a weight that is not a number", []string{"gzip;q=high"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := time.Now()

			rr, _ := serveExport(t, exportDatabase(), exportRequest("42", c.acceptEncoding...))

			after := time.Now()
			require.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
			assert.Equal(t, []string{"Accept-Encoding"}, rr.Header().Values("Vary"))
			body := rr.Body.Bytes()
			if c.gzip {
				assert.Equal(t, "gzip", rr.Header().Get("Content-Encoding"))
				reader, err := gzip.NewReader(bytes.NewReader(body))
				require.NoError(t, err, "the body is gzip")
				body, err = io.ReadAll(reader)
				require.NoError(t, err)
			} else {
				assert.Empty(t, rr.Header().Get("Content-Encoding"))
			}
			assertTheFixtureDocument(t, body, before, after)
		})
	}
}

// The answer has five minutes to reach the caller instead of the listener's 60 seconds, so a slow
// connection still receives a large file (decision 5).
func TestHandleUserExportGet_LiftsTheWriteDeadlineToFiveMinutes(t *testing.T) {
	before := time.Now()

	rr, _ := serveExport(t, exportDatabase(), exportRequest("42"))

	after := time.Now()
	require.Equal(t, http.StatusOK, rr.Code)
	require.Len(t, rr.deadlines, 1)
	assert.False(t, rr.deadlines[0].Before(before.Add(5*time.Minute)) || rr.deadlines[0].After(after.Add(5*time.Minute)),
		"the deadline %v is not five minutes after the request", rr.deadlines[0])
}

// A writer that takes no deadline, as no listener's does, still answers the export.
func TestHandleUserExportGet_AWriterWithNoDeadlineStillAnswers(t *testing.T) {
	rr := httptest.NewRecorder()
	auditLogger := &exportAudit{recorder: rr}
	before := time.Now()

	HandleUserExportGet(exportDatabase(), auditLogger, "https://auth.example.com").ServeHTTP(rr, exportRequest("42"))

	after := time.Now()
	require.Equal(t, http.StatusOK, rr.Code)
	assertTheFixtureDocument(t, rr.Body.Bytes(), before, after)
	assert.Len(t, auditLogger.events, 1)
}

// An export writes exported_user_data naming the user exported and who asked, once the answer has
// been written (decision 8).
func TestHandleUserExportGet_RecordsTheExportAfterTheAnswer(t *testing.T) {
	for _, acceptEncoding := range []string{"", "gzip"} {
		t.Run("Accept-Encoding "+acceptEncoding, func(t *testing.T) {
			rr, auditLogger := serveExport(t, exportDatabase(), exportRequest("42", acceptEncoding))

			require.Equal(t, http.StatusOK, rr.Code)
			require.Len(t, auditLogger.events, 1)
			event := auditLogger.events[0]
			assert.Equal(t, "exported_user_data", event.event)
			assert.Equal(t, map[string]interface{}{
				"user_id":        int64(42),
				"logged_in_user": "the-administrator",
			}, event.details)
			assert.Equal(t, rr.Body.Len(), event.bodyWritten, "the event is written once the whole answer is")
		})
	}
}

// interruptedWriter is a connection that takes the first half of the answer, then breaks.
type interruptedWriter struct{ *httptest.ResponseRecorder }

func (w *interruptedWriter) Write(p []byte) (int, error) {
	n, _ := w.ResponseRecorder.Write(p[:len(p)/2])
	return n, io.ErrClosedPipe
}

// An answer the caller did not receive whole is still recorded: part of the data has left the
// server either way (decision 8).
func TestHandleUserExportGet_RecordsAnExportTheCallerDidNotReceiveWhole(t *testing.T) {
	for _, acceptEncoding := range []string{"", "gzip"} {
		t.Run("Accept-Encoding "+acceptEncoding, func(t *testing.T) {
			rr := httptest.NewRecorder()
			auditLogger := &exportAudit{recorder: rr}

			HandleUserExportGet(exportDatabase(), auditLogger, "https://auth.example.com").ServeHTTP(
				&interruptedWriter{rr}, exportRequest("42", acceptEncoding))

			require.Positive(t, rr.Body.Len(), "part of the document left the server")
			require.Len(t, auditLogger.events, 1)
			assert.Equal(t, "exported_user_data", auditLogger.events[0].event)
			assert.Equal(t, map[string]interface{}{
				"user_id":        int64(42),
				"logged_in_user": "the-administrator",
			}, auditLogger.events[0].details)
		})
	}
}

// A refused or failed export answers the API's error envelope, uncompressed whatever the caller
// accepts, and records nothing.
func TestHandleUserExportGet_RefusalsAndFailuresAreUncompressedAndUnrecorded(t *testing.T) {
	for _, c := range []struct {
		name     string
		id       string
		database *userExportStore
		status   int
		code     string
	}{
		{"an id that is not a number", "abc", exportDatabase(), http.StatusBadRequest, "VALIDATION_ERROR"},
		{"an id that names no user", "43", exportDatabase(), http.StatusNotFound, "NOT_FOUND"},
		{"a failed read", "42", &userExportStore{failing: "*", err: errs.New("the database is down")}, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR"},
	} {
		t.Run(c.name, func(t *testing.T) {
			logtest.CaptureSlog(t)

			rr, auditLogger := serveExport(t, c.database, exportRequest(c.id, "gzip"))

			assert.Equal(t, c.status, rr.Code)
			assert.Empty(t, rr.Header().Get("Content-Encoding"))
			assert.Empty(t, rr.Header().Get("Content-Disposition"))
			var envelope map[string]string
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope), "a plain JSON envelope: %q", rr.Body.String())
			assert.Equal(t, c.code, envelope["error_code"])
			assert.Empty(t, auditLogger.events)
		})
	}
}

// The issuer comes from the request's settings; a request that carries none is a wiring fault,
// answered as the API's 500 and recorded nowhere.
func TestHandleUserExportGet_NoSettingsIsAFiveHundred(t *testing.T) {
	capture := logtest.CaptureSlog(t)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/users/42/export", nil)
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": "the-administrator"})
	r = withPathValue(r, "id", "42")

	rr, auditLogger := serveExport(t, exportDatabase(), r)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Empty(t, auditLogger.events)
	assert.Len(t, capture.Records(), 1)
}

// The secrets a seeded client carries, which no part of the document may copy.
const exportSeededClientSecret = "the-seeded-client-secret-ciphertext"

// exportEverythingDatabase holds the fixture user with one or more of each part the admin API
// reads about a user: attributes, two groups (one with attributes and permissions of its own, one
// with none), direct permissions, consents, two live sessions and one past its idle timeout, three
// legal document acceptances (one of a retired document) and a profile picture. Every list is
// answered out of id order, as nothing promises the reads' order. The sessions are timed from now.
func exportEverythingDatabase(now time.Time) *userExportStore {
	at := func(s string) sql.NullTime {
		parsed, err := time.Parse(time.RFC3339, s)
		if err != nil {
			panic(err)
		}
		return sql.NullTime{Time: parsed, Valid: true}
	}
	instant := func(s string) time.Time { return at(s).Time }
	store := exportDatabase()

	store.attributes = []record.UserAttribute{
		{ID: 12, CreatedAt: at("2025-03-01T10:00:00Z"), Key: "department", Value: "Sales", IncludeInIDToken: true, UserID: 42},
		{ID: 11, CreatedAt: at("2025-02-01T10:00:00Z"), Key: "employee_number", Value: "E-1001", IncludeInAccessToken: true, UserID: 42},
	}

	store.groups = []record.Group{
		{ID: 8, GroupIdentifier: "auditors", Description: "Auditors", IncludeInIDToken: true},
		{ID: 5, CreatedAt: at("2025-01-10T09:00:00Z"), GroupIdentifier: "sales", Description: "Sales team", IncludeInAccessToken: true},
	}
	store.memberCounts = map[int64]int{5: 3, 8: 1}
	store.clientMemberCounts = map[int64]int{5: 2}
	store.groupAttributes = map[int64][]record.GroupAttribute{
		5: {
			{ID: 31, Key: "region", Value: "south", IncludeInIDToken: true, GroupID: 5},
			{ID: 30, Key: "floor", Value: "2", GroupID: 5},
		},
	}
	store.groupPermissions = map[int64][]record.Permission{
		5: {
			{ID: 21, PermissionIdentifier: "orders:write", Description: "Write orders", ResourceID: 3},
			{ID: 20, PermissionIdentifier: "orders:read", Description: "Read orders", ResourceID: 3},
		},
	}
	store.groupRoles = map[int64][]record.GroupRole{
		5: {
			{ID: 502, GroupID: 5, RoleID: 51},
			{ID: 501, GroupID: 5, RoleID: 50},
		},
	}
	store.permissions = []record.Permission{
		{ID: 23, PermissionIdentifier: "manage-users", Description: "Manage users", ResourceID: 4},
		{ID: 22, PermissionIdentifier: "orders:export", Description: "Export orders", ResourceID: 3},
	}
	store.userRoles = []record.UserRole{
		{ID: 402, UserID: 42, RoleID: 52},
		{ID: 401, UserID: 42, RoleID: 50},
	}
	store.roles = map[int64]record.Role{
		50: {ID: 50, CreatedAt: at("2025-04-01T00:00:00Z"), RoleIdentifier: "order-approver", Description: "Approves orders", IncludeInIDToken: true, IncludeInAccessToken: true},
		51: {ID: 51, CreatedAt: at("2025-04-02T00:00:00Z"), RoleIdentifier: "order-auditor", Description: "Audits orders", IncludeInIDToken: true, IncludeInAccessToken: false},
		52: {ID: 52, CreatedAt: at("2025-04-03T00:00:00Z"), RoleIdentifier: "empty-role", Description: "No permissions yet", IncludeInIDToken: false, IncludeInAccessToken: true},
	}
	store.rolePermissions = map[int64][]record.Permission{
		50: {
			{ID: 25, PermissionIdentifier: "orders:approve", Description: "Approve orders", ResourceID: 3},
			{ID: 24, PermissionIdentifier: "orders:review", Description: "Review orders", ResourceID: 3},
		},
		51: {
			{ID: 26, PermissionIdentifier: "orders:audit", Description: "Audit orders", ResourceID: 3},
		},
	}
	store.resources = map[int64]record.Resource{
		3: {ID: 3, ResourceIdentifier: "orders-api", Description: "Orders API"},
		4: {ID: 4, ResourceIdentifier: "authserver", Description: "Authserver"},
	}

	store.clients = map[int64]record.Client{
		100: {ID: 100, ClientIdentifier: "shop", Description: "The shop", DisplayName: "Shop", ShowDisplayName: true,
			ClientSecretEncrypted: []byte(exportSeededClientSecret)},
		101: {ID: 101, ClientIdentifier: "forum", Description: "Forum app",
			ClientSecretEncrypted: []byte(exportSeededClientSecret)},
	}
	store.consents = []record.UserConsent{
		{ID: 41, UserID: 42, ClientID: 101, Scope: "openid email", GrantedAt: at("2026-02-01T08:00:00Z")},
		{ID: 40, UserID: 42, ClientID: 100, Scope: "openid profile", GrantedAt: at("2026-01-01T08:00:00Z")},
	}

	store.sessions = []record.UserSession{
		{ID: 62, SessionIdentifier: "sid-62", Started: now.Add(-48 * time.Hour), LastAccessed: now.Add(-47 * time.Hour),
			AuthTime: now.Add(-48 * time.Hour), AuthMethods: "pwd", ACRLevel: record.ACRLevel1, IPAddress: "192.0.2.9", UserID: 42},
		{ID: 61, SessionIdentifier: "sid-61", Started: now.Add(-time.Hour), LastAccessed: now.Add(-10 * time.Minute),
			AuthTime: now.Add(-time.Hour), AuthMethods: "pwd otp", ACRLevel: record.ACRLevel2Mandatory, IPAddress: "203.0.113.7",
			DeviceName: "Firefox", DeviceType: "desktop", DeviceOS: "Linux", UserAgent: "Mozilla/5.0 (X11)", UserID: 42},
		{ID: 60, SessionIdentifier: "sid-60", Started: now.Add(-2 * time.Hour), LastAccessed: now.Add(-20 * time.Minute),
			AuthTime: now.Add(-2 * time.Hour), AuthMethods: "pwd", ACRLevel: record.ACRLevel1, IPAddress: "198.51.100.4",
			DeviceName: "Safari", DeviceType: "mobile", DeviceOS: "iOS", UserAgent: "Mozilla/5.0 (iPhone)", UserID: 42},
	}
	store.sessionClients = map[int64][]record.UserSessionClient{
		// Session 61's forum association is the later one, answered first.
		61: {{ID: 802, UserSessionID: 61, ClientID: 101}, {ID: 801, UserSessionID: 61, ClientID: 100}},
		60: {{ID: 800, UserSessionID: 60, ClientID: 100}},
		62: {{ID: 803, UserSessionID: 62, ClientID: 100}},
	}

	// The database answers acceptances in the order they were stored; AcceptedBy turns them the
	// latest first.
	store.acceptances = []record.LegalDocumentAcceptance{
		{ID: 70, AcceptedAt: instant("2025-01-02T00:00:00Z"), UserID: 42, LegalDocumentVersionID: 900},
		{ID: 71, AcceptedAt: instant("2025-05-02T00:00:00Z"), UserID: 42, LegalDocumentVersionID: 910},
		{ID: 72, AcceptedAt: instant("2026-01-02T00:00:00Z"), UserID: 42, LegalDocumentVersionID: 901},
	}
	store.legalDocuments = []record.LegalDocument{
		{ID: 90, ShortName: "terms"},
		{ID: 91, ShortName: "house-rules", RetiredAt: at("2026-06-01T00:00:00Z")},
	}
	store.legalVersions = map[int64]record.LegalDocumentVersion{
		900: {ID: 900, PublishedAt: instant("2025-01-01T00:00:00Z"), LegalDocumentID: 90, VersionNumber: 1, Title: "Terms of use"},
		901: {ID: 901, PublishedAt: instant("2026-01-01T00:00:00Z"), LegalDocumentID: 90, VersionNumber: 2, Title: "Terms of use, revised"},
		910: {ID: 910, PublishedAt: instant("2025-05-01T00:00:00Z"), LegalDocumentID: 91, VersionNumber: 1, Title: "House rules"},
	}

	// The first four bytes of a PNG: 89 50 4e 47, which is iVBORw== in base64.
	store.picture = &record.UserProfilePicture{ID: 3, UserID: 42, ContentType: "image/png", Picture: []byte{0x89, 'P', 'N', 'G'}}

	// Remembered browsers returned in newest-first SQL order (91, 93, 92) with creation times out
	// of insertion order and a tie (92 and 93), plus expired, invalidated and foreign rows. The
	// export orders active entries by ascending numeric ID (91, 92, 93) and drops both IDs.
	store.rememberedBrowsers = []record.RememberedBrowser{
		{
			ID: 91, UserID: 42, ManagementID: "11111111111111111111111111111111",
			BrowserName: "Chrome 131", BrowserOS: "macOS",
			CreatedAt:  now.Add(-time.Hour),
			LastUsedAt: sql.NullTime{Time: now.Add(-15 * time.Minute), Valid: true},
			ExpiresAt:  now.Add(45 * 24 * time.Hour),
		},
		{
			ID: 93, UserID: 42, ManagementID: "33333333333333333333333333333333",
			BrowserName: "Safari 18", BrowserOS: "iOS",
			CreatedAt: now.Add(-2 * time.Hour),
			ExpiresAt: now.Add(10 * 24 * time.Hour),
		},
		{
			ID: 92, UserID: 42, ManagementID: "22222222222222222222222222222222",
			BrowserName: "Firefox 132", BrowserOS: "Linux",
			CreatedAt: now.Add(-2 * time.Hour),
			ExpiresAt: now.Add(20 * 24 * time.Hour),
		},
		{
			ID: 94, UserID: 42, ManagementID: "44444444444444444444444444444444",
			BrowserName: "ExpiredBrowser", BrowserOS: "Windows",
			CreatedAt: now.Add(-5 * time.Hour),
			ExpiresAt: now.Add(-time.Minute),
		},
		{
			ID: 95, UserID: 42, ManagementID: "55555555555555555555555555555555",
			BrowserName: "StaleAuthGenBrowser", BrowserOS: "Linux",
			CreatedAt: now.Add(-3 * time.Hour),
			ExpiresAt: now.Add(10 * 24 * time.Hour), AuthStateGeneration: 99,
		},
		{
			ID: 96, UserID: 42, ManagementID: "66666666666666666666666666666666",
			BrowserName: "StaleOTPGenBrowser", BrowserOS: "Linux",
			CreatedAt: now.Add(-3 * time.Hour),
			ExpiresAt: now.Add(10 * 24 * time.Hour), OTPConfigGeneration: 99,
		},
		{
			ID: 97, UserID: 999, ManagementID: "77777777777777777777777777777777",
			BrowserName: "ForeignOwnerBrowser", BrowserOS: "Windows",
			CreatedAt: now.Add(-3 * time.Hour),
			ExpiresAt: now.Add(10 * 24 * time.Hour),
		},
	}
	return store
}

// exportEverythingParts is what the document holds for exportEverythingDatabase beside the user,
// written out by hand: each entry as the matching admin API read answers it (roles with
// identifier, description and permissions only; active remembered browsers with only the five
// display fields in ascending numeric ID order, omitting managementId), every list in ascending
// id order, the group attribute no app receives (floor) left out (#782 decision 8), a session's
// apps by their association's, the expired session and non-active/foreign remembered browsers
// left out, and the picture as its content type and base64 bytes. The eight %s are session 60's
// start and last access, session 61's start and last access, then remembered browser 91's last
// use and policy-capped expiry, browser 92's expiry, and browser 93's expiry.
const exportEverythingParts = `{
	"attributes": [
		{"id": 11, "createdAt": "2025-02-01T10:00:00Z", "updatedAt": null, "key": "employee_number",
			"value": "E-1001", "includeInIdToken": false, "includeInAccessToken": true, "userId": 42},
		{"id": 12, "createdAt": "2025-03-01T10:00:00Z", "updatedAt": null, "key": "department",
			"value": "Sales", "includeInIdToken": true, "includeInAccessToken": false, "userId": 42}
	],
	"groups": [
		{"id": 5, "createdAt": "2025-01-10T09:00:00Z", "updatedAt": null, "groupIdentifier": "sales",
			"description": "Sales team", "includeInIdToken": false, "includeInAccessToken": true, "memberCount": 3, "clientMemberCount": 2,
			"attributes": [
				{"id": 31, "createdAt": null, "updatedAt": null, "key": "region", "value": "south",
					"includeInIdToken": true, "includeInAccessToken": false, "groupId": 5}
			],
			"permissions": [
				{"id": 20, "permissionIdentifier": "orders:read", "description": "Read orders", "resourceId": 3,
					"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}},
				{"id": 21, "permissionIdentifier": "orders:write", "description": "Write orders", "resourceId": 3,
					"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
			],
			"roles": [
				{"roleIdentifier": "order-approver", "description": "Approves orders", "permissions": [
					{"id": 24, "permissionIdentifier": "orders:review", "description": "Review orders", "resourceId": 3,
						"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}},
					{"id": 25, "permissionIdentifier": "orders:approve", "description": "Approve orders", "resourceId": 3,
						"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
				]},
				{"roleIdentifier": "order-auditor", "description": "Audits orders", "permissions": [
					{"id": 26, "permissionIdentifier": "orders:audit", "description": "Audit orders", "resourceId": 3,
						"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
				]}
			]},
		{"id": 8, "createdAt": null, "updatedAt": null, "groupIdentifier": "auditors",
			"description": "Auditors", "includeInIdToken": true, "includeInAccessToken": false, "memberCount": 1, "clientMemberCount": 0,
			"attributes": [], "permissions": [], "roles": []}
	],
	"permissions": [
		{"id": 22, "permissionIdentifier": "orders:export", "description": "Export orders", "resourceId": 3,
			"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}},
		{"id": 23, "permissionIdentifier": "manage-users", "description": "Manage users", "resourceId": 4,
			"resource": {"id": 4, "resourceIdentifier": "authserver", "description": "Authserver", "isSystemLevelResource": true}}
	],
	"roles": [
		{"roleIdentifier": "order-approver", "description": "Approves orders", "permissions": [
			{"id": 24, "permissionIdentifier": "orders:review", "description": "Review orders", "resourceId": 3,
				"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}},
			{"id": 25, "permissionIdentifier": "orders:approve", "description": "Approve orders", "resourceId": 3,
				"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
		]},
		{"roleIdentifier": "empty-role", "description": "No permissions yet", "permissions": []}
	],
	"consents": [
		{"id": 40, "createdAt": null, "updatedAt": null, "clientId": 100, "userId": 42, "scope": "openid profile",
			"grantedAt": "2026-01-01T08:00:00Z", "clientIdentifier": "shop", "clientName": "Shop",
			"clientNameUnverified": false, "clientDescription": "The shop"},
		{"id": 41, "createdAt": null, "updatedAt": null, "clientId": 101, "userId": 42, "scope": "openid email",
			"grantedAt": "2026-02-01T08:00:00Z", "clientIdentifier": "forum", "clientName": "forum",
			"clientNameUnverified": false, "clientDescription": "Forum app"}
	],
	"sessions": [
		{"id": 60, "createdAt": null, "updatedAt": null, "sessionIdentifier": "sid-60", "started": %[1]s,
			"lastAccessed": %[2]s, "authMethods": "pwd", "acrLevel": "urn:goiabada:level1", "authTime": %[1]s,
			"ipAddress": "198.51.100.4", "deviceName": "Safari", "deviceType": "mobile", "deviceOS": "iOS",
			"userAgent": "Mozilla/5.0 (iPhone)", "userId": 42, "isCurrent": false, "keptSignedIn": false,
			"clientIdentifiers": ["shop"], "clients": [{"clientIdentifier": "shop", "name": "Shop", "nameUnverified": false}]},
		{"id": 61, "createdAt": null, "updatedAt": null, "sessionIdentifier": "sid-61", "started": %[3]s,
			"lastAccessed": %[4]s, "authMethods": "pwd otp", "acrLevel": "urn:goiabada:level2_mandatory", "authTime": %[3]s,
			"ipAddress": "203.0.113.7", "deviceName": "Firefox", "deviceType": "desktop", "deviceOS": "Linux",
			"userAgent": "Mozilla/5.0 (X11)", "userId": 42, "isCurrent": false, "keptSignedIn": false,
			"clientIdentifiers": ["shop", "forum"], "clients": [
				{"clientIdentifier": "shop", "name": "Shop", "nameUnverified": false},
				{"clientIdentifier": "forum", "name": "forum", "nameUnverified": false}]}
	],
	"rememberedBrowsers": [
		{"browserName": "Chrome 131", "browserOS": "macOS", "createdAt": %[3]s, "lastUsedAt": %[5]s, "expiresAt": %[6]s},
		{"browserName": "Firefox 132", "browserOS": "Linux", "createdAt": %[1]s, "lastUsedAt": null, "expiresAt": %[7]s},
		{"browserName": "Safari 18", "browserOS": "iOS", "createdAt": %[1]s, "lastUsedAt": null, "expiresAt": %[8]s}
	],
	"legalDocumentAcceptances": [
		{"id": 70, "acceptedAt": "2025-01-02T00:00:00Z", "legalDocumentId": 90, "shortName": "terms", "version": 1,
			"title": "Terms of use", "publishedAt": "2025-01-01T00:00:00Z", "retired": false,
			"url": "https://auth.example.com/legal/terms/versions/1"},
		{"id": 71, "acceptedAt": "2025-05-02T00:00:00Z", "legalDocumentId": 91, "shortName": "house-rules", "version": 1,
			"title": "House rules", "publishedAt": "2025-05-01T00:00:00Z", "retired": true, "url": null},
		{"id": 72, "acceptedAt": "2026-01-02T00:00:00Z", "legalDocumentId": 90, "shortName": "terms", "version": 2,
			"title": "Terms of use, revised", "publishedAt": "2026-01-01T00:00:00Z", "retired": false,
			"url": "https://auth.example.com/legal/terms/versions/2"}
	],
	"profilePicture": {"contentType": "image/png", "data": "iVBORw=="}
}`

// exportedParts is the document's parts that exportEverythingParts describes, out of a plain body.
func exportedParts(t *testing.T, body []byte) string {
	t.Helper()
	var parts map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &parts), "%q", body)
	picked := map[string]json.RawMessage{}
	for _, key := range []string{"attributes", "groups", "permissions", "roles", "consents", "sessions", "rememberedBrowsers", "legalDocumentAcceptances", "profilePicture"} {
		picked[key] = parts[key]
	}
	out, err := json.Marshal(picked)
	require.NoError(t, err)
	return string(out)
}

// The document holds what the admin API reads about the user, each entry as the matching read
// answers it and every list in id order, oldest first, so two exports of one person compare line
// by line (#781 decision 3). Sessions are the live ones, by the rule GET /users/{id}/sessions
// applies, and none is marked current, even the caller's own: the document is the same whoever asks.
func TestHandleUserExportGet_HoldsWhatTheAdminAPIReadsAboutTheUser(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	database := exportEverythingDatabase(now)
	r := exportRequest("42")
	// The caller's own token names session 61.
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": "the-administrator", "sid": "sid-61"})

	rr, _ := serveExport(t, database, r)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	quoted := func(at time.Time) string { return `"` + at.Format(time.RFC3339) + `"` }
	assert.JSONEq(t, fmt.Sprintf(exportEverythingParts,
		quoted(now.Add(-2*time.Hour)), quoted(now.Add(-20*time.Minute)),
		quoted(now.Add(-time.Hour)), quoted(now.Add(-10*time.Minute)),
		quoted(now.Add(-15*time.Minute)), quoted(now.Add(-time.Hour).Add(30*24*time.Hour)),
		quoted(now.Add(20*24*time.Hour)), quoted(now.Add(10*24*time.Hour))),
		exportedParts(t, rr.Body.Bytes()))

	// Every read about the user named this user.
	for _, name := range []string{"GetUserAttributesByUserID", "UserLoadGroups", "UserLoadPermissions", "GetUserRolesByUserID",
		"GetConsentsByUserID", "GetUserSessionsByUserID", "GetUserByIDForUpdate", "GetRememberedBrowsersByUserIDForUpdate",
		"GetLegalDocumentAcceptancesByUserID", "GetUserProfilePictureByUserID"} {
		assert.Equal(t, []int64{42}, database.reads[name], name)
	}
	assert.Equal(t, []int64{1}, database.reads["GetSettingsByIDForShare"])
	assert.Len(t, database.reads["GetGroupRolesByGroupIDs"], 1, "group roles are read in one batched call")
	assert.Len(t, database.reads["GetRolesByIDs"], 1, "direct and group roles are read in one batched call")
	assert.Len(t, database.reads["RolesLoadPermissions"], 1, "role permissions are loaded in one batched call")
	assert.Len(t, database.reads["GetLegalDocumentVersionsByIDs"], 1, "accepted versions are read in one batched call")
}

// Nothing secret reaches the document from the parts either: the clients loaded onto consents and
// sessions carry an encrypted secret, which no mapping copies.
func TestHandleUserExportGet_ThePartsHoldNoSecret(t *testing.T) {
	rr, _ := serveExport(t, exportEverythingDatabase(time.Now().UTC()), exportRequest("42"))

	require.Equal(t, http.StatusOK, rr.Code)
	assert.NotContains(t, rr.Body.String(), exportSeededClientSecret)
	assert.NotContains(t, rr.Body.String(), base64.StdEncoding.EncodeToString([]byte(exportSeededClientSecret)))
	assert.NotContains(t, rr.Body.String(), "$2a$10$theseededpasswordhashofana")
	assert.NotContains(t, rr.Body.String(), "the-seeded-otp-secret")
	for _, forbidden := range []string{
		"managementId",
		"11111111111111111111111111111111",
		"22222222222222222222222222222222",
		"33333333333333333333333333333333",
		"ExpiredBrowser",
		"StaleAuthGenBrowser",
		"StaleOTPGenBrowser",
		"ForeignOwnerBrowser",
	} {
		assert.NotContains(t, rr.Body.String(), forbidden)
	}
}

// The handler reads every part before it answers, so a read that fails is the API's clean 500,
// never a document with a part missing, and records nothing (decision 5).
func TestHandleUserExportGet_AFailedReadOfAnyPartIsAFiveHundred(t *testing.T) {
	for _, read := range []string{
		"GetUserAttributesByUserID", "UserLoadGroups", "CountGroupMembers", "CountGroupClientMembersByGroupIDs", "GetGroupAttributesByGroupID",
		"GroupLoadPermissions", "GetGroupRolesByGroupIDs", "UserLoadPermissions", "GetUserRolesByUserID",
		"GetRolesByIDs", "RolesLoadPermissions", "GetResourceByID", "GetConsentsByUserID",
		"UserConsentsLoadClients", "GetUserSessionsByUserID", "UserSessionsLoadClients", "GetClientsByIDs",
		"GetLegalDocumentAcceptancesByUserID", "GetLegalDocumentVersionsByIDs", "GetAllLegalDocuments",
		"GetUserProfilePictureByUserID", "GetRefreshTokensByUserID", "GetCodeByID", "IsRefreshTokenFamilyRevoked",
		"RunInTransaction", "GetUserByIDForUpdate", "GetSettingsByIDForShare", "GetRememberedBrowsersByUserIDForUpdate",
		"GetAuditLogsByUserID",
	} {
		t.Run(read, func(t *testing.T) {
			logtest.CaptureSlog(t)
			database := exportEverythingDatabase(time.Now().UTC())
			tokens := exportRefreshTokensDatabase()
			database.refreshTokens, database.codes, database.revokedFamilies = tokens.refreshTokens, tokens.codes, tokens.revokedFamilies
			database.clients[102] = tokens.clients[102]
			database.failing, database.err = read, errs.New("the database is down")

			rr, auditLogger := serveExport(t, database, exportRequest("42", "gzip"))

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.NotEmpty(t, database.reads[read], "the read was made")
			assert.Empty(t, rr.Header().Get("Content-Encoding"))
			assert.Empty(t, rr.Header().Get("Content-Disposition"))
			var envelope map[string]string
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &envelope), "a plain JSON envelope: %q", rr.Body.String())
			assert.Equal(t, "INTERNAL_SERVER_ERROR", envelope["error_code"])
			assert.Empty(t, auditLogger.events)
		})
	}
}

// A user with nothing beside the profile has every list empty, never null, and no picture.
func TestHandleUserExportGet_AUserWithNothingElseHasEmptyListsAndNoPicture(t *testing.T) {
	rr, _ := serveExport(t, exportDatabase(), exportRequest("42"))

	require.Equal(t, http.StatusOK, rr.Code)
	assert.JSONEq(t, `{"attributes": [], "groups": [], "permissions": [], "roles": [], "consents": [], "sessions": [],
		"rememberedBrowsers": [], "legalDocumentAcceptances": [], "profilePicture": null}`, exportedParts(t, rr.Body.Bytes()))
	assert.JSONEq(t, `[]`, exportedPart(t, rr.Body.Bytes(), "refreshTokens"))
}

// exportedPart is one part of the document, out of a plain body.
func exportedPart(t *testing.T, body []byte, key string) string {
	t.Helper()
	var parts map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &parts), "%q", body)
	return string(parts[key])
}

// The secrets the seeded refresh tokens' codes carry: the code's hash, its PKCE challenge and its
// nonce, none of which is part of a refresh token's entry.
const (
	exportSeededCodeHash      = "the-seeded-code-hash-of-the-authorization-code"
	exportSeededCodeChallenge = "the-seeded-pkce-code-challenge"
	exportSeededCodeNonce     = "the-seeded-nonce"
)

// exportRefreshTokensDatabase holds the fixture user with six refresh token rows, answered out of
// id order: a code-flow grant of the shop's (code 500) rotated once, so its first token is revoked
// as rotated out and its second is live; an offline code-flow token of the forum's (code 501),
// whose own row is live but whose code is marked revoked; a password-grant grant of the command
// line tool's rotated once, its second token issued months after the password was checked; and a
// password-grant token whose own row is live but whose family is recorded as revoked, issued before
// the row recorded when the password was checked.
func exportRefreshTokensDatabase() *userExportStore {
	at := func(s string) sql.NullTime {
		parsed, err := time.Parse(time.RFC3339, s)
		if err != nil {
			panic(err)
		}
		return sql.NullTime{Time: parsed, Valid: true}
	}
	id := func(n int64) sql.NullInt64 { return sql.NullInt64{Int64: n, Valid: true} }
	store := exportDatabase()

	store.clients = map[int64]record.Client{
		100: {ID: 100, ClientIdentifier: "shop", Description: "The shop", DisplayName: "Shop", ShowDisplayName: true,
			ClientSecretEncrypted: []byte(exportSeededClientSecret)},
		101: {ID: 101, ClientIdentifier: "forum", Description: "Forum app",
			ClientSecretEncrypted: []byte(exportSeededClientSecret)},
		// A client that registered itself: the name it gave is its own claim.
		102: {ID: 102, ClientIdentifier: "cli-tool", Description: "Ana's command line", CreatedViaDCR: true,
			ClientSecretEncrypted: []byte(exportSeededClientSecret)},
	}
	store.codes = map[int64]record.Code{
		500: {ID: 500, CodeHash: exportSeededCodeHash, ClientID: 100, Scope: "openid profile email",
			CodeChallenge: sql.NullString{String: exportSeededCodeChallenge, Valid: true}, Nonce: exportSeededCodeNonce,
			UserID: 42, IPAddress: "203.0.113.7", UserAgent: "Mozilla/5.0 (X11)",
			AuthenticatedAt: at("2026-10-01T09:00:00Z").Time, SessionIdentifier: "sid-61", Used: true},
		501: {ID: 501, CodeHash: exportSeededCodeHash, ClientID: 101, Scope: "openid offline_access",
			UserID: 42, IPAddress: "198.51.100.4", UserAgent: "Mozilla/5.0 (iPhone)",
			AuthenticatedAt: at("2026-09-01T08:00:00Z").Time, SessionIdentifier: "sid-60", Used: true, Revoked: true},
	}
	store.revokedFamilies = map[string]bool{"jti-84": true}
	store.refreshTokens = []record.RefreshToken{
		{ID: 86, UserID: id(42), ClientID: id(102), RefreshTokenJTI: "jti-86", PreviousRefreshTokenJTI: "jti-83",
			FirstRefreshTokenJTI: "jti-83", RefreshTokenType: "Offline", Scope: "openid offline_access",
			IssuedAt: at("2026-10-15T07:00:00Z"), ExpiresAt: at("2026-11-14T07:00:00Z"), MaxLifetime: at("2027-08-01T07:00:00Z"),
			AuthenticatedAt: at("2026-08-01T07:00:00Z")},
		{ID: 81, CodeID: id(500), RefreshTokenJTI: "jti-81", FirstRefreshTokenJTI: "jti-81", SessionIdentifier: "sid-61",
			RefreshTokenType: "Refresh", Scope: "openid profile email",
			IssuedAt: at("2026-10-01T09:00:05Z"), ExpiresAt: at("2026-10-01T11:00:05Z"), Revoked: true},
		{ID: 85, CodeID: id(501), RefreshTokenJTI: "jti-85", FirstRefreshTokenJTI: "jti-85",
			RefreshTokenType: "Offline", Scope: "openid offline_access",
			IssuedAt: at("2026-09-01T08:00:02Z"), ExpiresAt: at("2026-10-01T08:00:02Z"), MaxLifetime: at("2027-09-01T08:00:02Z")},
		{ID: 83, UserID: id(42), ClientID: id(102), RefreshTokenJTI: "jti-83", FirstRefreshTokenJTI: "jti-83",
			RefreshTokenType: "Offline", Scope: "openid offline_access",
			IssuedAt: at("2026-08-01T07:00:00Z"), ExpiresAt: at("2026-08-31T07:00:00Z"), MaxLifetime: at("2027-08-01T07:00:00Z"),
			Revoked: true, AuthenticatedAt: at("2026-08-01T07:00:00Z")},
		{ID: 84, UserID: id(42), ClientID: id(102), RefreshTokenJTI: "jti-84", FirstRefreshTokenJTI: "jti-84",
			RefreshTokenType: "Offline", Scope: "openid",
			IssuedAt: at("2025-06-01T07:00:00Z"), ExpiresAt: at("2025-07-01T07:00:00Z"), MaxLifetime: at("2026-06-01T07:00:00Z")},
		{ID: 82, CodeID: id(500), RefreshTokenJTI: "jti-82", PreviousRefreshTokenJTI: "jti-81", FirstRefreshTokenJTI: "jti-81",
			SessionIdentifier: "sid-61", RefreshTokenType: "Refresh", Scope: "openid profile",
			IssuedAt: at("2026-10-01T10:00:00Z"), ExpiresAt: at("2026-10-01T12:00:00Z")},
	}
	return store
}

// exportRefreshTokens is the document's refreshTokens for exportRefreshTokensDatabase, written out
// by hand from decision 4. In id order: 81 and 82 carry the shop's sign-in from code 500, 81
// revoked by its own row; 83 and 86 are the password grant's, with no sign-in address or browser
// and the time the password was checked, which 86 keeps from 83 though it was issued later; 84 is
// revoked by its family and has no sign-in time stored; 85 is revoked by its code, and as an
// offline token has a maximum lifetime and no session.
const exportRefreshTokens = `[
	{"clientIdentifier": "shop", "clientName": "Shop", "clientNameUnverified": false, "scope": "openid profile email",
		"type": "Refresh", "issuedAt": "2026-10-01T09:00:05Z", "expiresAt": "2026-10-01T11:00:05Z", "maxLifetime": null,
		"sessionIdentifier": "sid-61", "jti": "jti-81", "revoked": true,
		"ipAddress": "203.0.113.7", "userAgent": "Mozilla/5.0 (X11)", "authenticatedAt": "2026-10-01T09:00:00Z"},
	{"clientIdentifier": "shop", "clientName": "Shop", "clientNameUnverified": false, "scope": "openid profile",
		"type": "Refresh", "issuedAt": "2026-10-01T10:00:00Z", "expiresAt": "2026-10-01T12:00:00Z", "maxLifetime": null,
		"sessionIdentifier": "sid-61", "jti": "jti-82", "revoked": false,
		"ipAddress": "203.0.113.7", "userAgent": "Mozilla/5.0 (X11)", "authenticatedAt": "2026-10-01T09:00:00Z"},
	{"clientIdentifier": "cli-tool", "clientName": "Ana's command line", "clientNameUnverified": true, "scope": "openid offline_access",
		"type": "Offline", "issuedAt": "2026-08-01T07:00:00Z", "expiresAt": "2026-08-31T07:00:00Z", "maxLifetime": "2027-08-01T07:00:00Z",
		"sessionIdentifier": "", "jti": "jti-83", "revoked": true,
		"ipAddress": "", "userAgent": "", "authenticatedAt": "2026-08-01T07:00:00Z"},
	{"clientIdentifier": "cli-tool", "clientName": "Ana's command line", "clientNameUnverified": true, "scope": "openid",
		"type": "Offline", "issuedAt": "2025-06-01T07:00:00Z", "expiresAt": "2025-07-01T07:00:00Z", "maxLifetime": "2026-06-01T07:00:00Z",
		"sessionIdentifier": "", "jti": "jti-84", "revoked": true,
		"ipAddress": "", "userAgent": "", "authenticatedAt": null},
	{"clientIdentifier": "forum", "clientName": "forum", "clientNameUnverified": false, "scope": "openid offline_access",
		"type": "Offline", "issuedAt": "2026-09-01T08:00:02Z", "expiresAt": "2026-10-01T08:00:02Z", "maxLifetime": "2027-09-01T08:00:02Z",
		"sessionIdentifier": "", "jti": "jti-85", "revoked": true,
		"ipAddress": "198.51.100.4", "userAgent": "Mozilla/5.0 (iPhone)", "authenticatedAt": "2026-09-01T08:00:00Z"},
	{"clientIdentifier": "cli-tool", "clientName": "Ana's command line", "clientNameUnverified": true, "scope": "openid offline_access",
		"type": "Offline", "issuedAt": "2026-10-15T07:00:00Z", "expiresAt": "2026-11-14T07:00:00Z", "maxLifetime": "2027-08-01T07:00:00Z",
		"sessionIdentifier": "", "jti": "jti-86", "revoked": false,
		"ipAddress": "", "userAgent": "", "authenticatedAt": "2026-08-01T07:00:00Z"}
]`

// The document lists every refresh token row the auth server holds for the user, rotated-out and
// revoked ones included, in id order (#781 decision 4). A token is revoked when its own row, its
// authorization code or its rotation family is marked revoked. Its sign-in's address and browser
// come from its code, and are empty for a password-grant token, which has none; its sign-in time
// comes from the code, or from a password-grant token's own row, kept through rotation.
func TestHandleUserExportGet_ListsEveryRefreshToken(t *testing.T) {
	database := exportRefreshTokensDatabase()

	rr, _ := serveExport(t, database, exportRequest("42", "gzip"))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	reader, err := gzip.NewReader(bytes.NewReader(rr.Body.Bytes()))
	require.NoError(t, err)
	body, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.JSONEq(t, exportRefreshTokens, exportedPart(t, body, "refreshTokens"))
	assert.Equal(t, []int64{42}, database.reads["GetRefreshTokensByUserID"])
	// Each code is read once, however many of its grant's tokens there are.
	assert.ElementsMatch(t, []int64{500, 501}, database.reads["GetCodeByID"])
}

// A code-flow token whose code is gone by the time it is read, as when cleanup deleted it between
// the two reads, is still listed, with nothing of the sign-in or the client to tell.
func TestHandleUserExportGet_ARefreshTokenWhoseCodeIsGone(t *testing.T) {
	database := exportRefreshTokensDatabase()
	database.refreshTokens = []record.RefreshToken{{ID: 90, CodeID: sql.NullInt64{Int64: 599, Valid: true},
		RefreshTokenJTI: "jti-90", FirstRefreshTokenJTI: "jti-90", SessionIdentifier: "sid-9",
		RefreshTokenType: "Refresh", Scope: "openid"}}

	rr, _ := serveExport(t, database, exportRequest("42"))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.JSONEq(t, `[{"clientIdentifier": "", "clientName": "", "clientNameUnverified": false, "scope": "openid",
		"type": "Refresh", "issuedAt": null, "expiresAt": null, "maxLifetime": null,
		"sessionIdentifier": "sid-9", "jti": "jti-90", "revoked": false,
		"ipAddress": "", "userAgent": "", "authenticatedAt": null}]`, exportedPart(t, rr.Body.Bytes(), "refreshTokens"))
}

// Nothing secret comes with the refresh tokens: their codes carry a hash, a PKCE challenge and a
// nonce, and their clients an encrypted secret, which no entry copies. A refresh token itself is
// never stored, only its jti.
func TestHandleUserExportGet_TheRefreshTokensHoldNoSecret(t *testing.T) {
	rr, _ := serveExport(t, exportRefreshTokensDatabase(), exportRequest("42"))

	require.Equal(t, http.StatusOK, rr.Code)
	for _, secret := range []string{exportSeededCodeHash, exportSeededCodeChallenge, exportSeededCodeNonce,
		exportSeededClientSecret, base64.StdEncoding.EncodeToString([]byte(exportSeededClientSecret))} {
		assert.NotContains(t, rr.Body.String(), secret)
	}
}

// The subject of the administrator, user 7, whose token acted on the fixture user: no part of the
// document may carry it.
const exportAdministratorSubject = "5d1c9e7a-3b2f-4c6d-8e9f-0a1b2c3d4e5f"

// exportAuditEventsDatabase holds the fixture user, Ana (user 42), with nine audit rows, answered
// out of id order: an earlier export by the administrator (user 7); the administrator's change to
// Ana; Ana's change to herself; Ana, as an administrator, changing user 9; a sign-in of Ana's on a
// browser that still carried user 77's session; a change by a client credentials token; a grant by
// the recover command; the administrator ending one of Ana's sessions, whose session id is past
// what a float64 holds exactly; and user 88's sign-in replacing Ana's remembered browser.
func exportAuditEventsDatabase() *userExportStore {
	at := func(s string) time.Time {
		parsed, err := time.Parse(time.RFC3339, s)
		if err != nil {
			panic(err)
		}
		return parsed
	}
	id := func(n int64) sql.NullInt64 { return sql.NullInt64{Int64: n, Valid: true} }
	store := exportDatabase()
	store.auditLogs = []record.AuditLog{
		{ID: 304, CreatedAt: at("2026-10-04T08:00:00Z"), AuditEvent: "cross_user_session_replaced", RequestID: "req-304",
			Details: `{"client_id":100,"previous_session_identifier":"sid-77","previous_user_id":77,"user_id":42}`,
			UserID:  id(42)},
		{ID: 301, CreatedAt: at("2026-10-01T08:00:00Z"), AuditEvent: "updated_user_details", RequestID: "req-301",
			Details: `{"logged_in_user":"` + exportAdministratorSubject + `","user_id":42}`,
			UserID:  id(42), LoggedInUserID: id(7)},
		{ID: 306, CreatedAt: at("2026-10-06T08:00:00Z"), AuditEvent: "updated_user_permissions", RequestID: "",
			Details: `{"command":"recover","user_id":42}`,
			UserID:  id(42)},
		{ID: 302, CreatedAt: at("2026-10-02T08:00:00Z"), AuditEvent: "updated_user_profile", RequestID: "req-302",
			Details: `{"logged_in_user":"7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b","user_id":42}`,
			UserID:  id(42), LoggedInUserID: id(42)},
		{ID: 300, CreatedAt: at("2026-09-30T08:00:00Z"), AuditEvent: "exported_user_data", RequestID: "req-300",
			Details: `{"logged_in_user":"` + exportAdministratorSubject + `","user_id":42}`,
			UserID:  id(42), LoggedInUserID: id(7)},
		{ID: 305, CreatedAt: at("2026-10-05T08:00:00Z"), AuditEvent: "updated_user_details", RequestID: "req-305",
			Details: `{"logged_in_user":"provisioning-client","user_id":42}`,
			UserID:  id(42)},
		{ID: 303, CreatedAt: at("2026-10-03T08:00:00Z"), AuditEvent: "updated_user_details", RequestID: "req-303",
			Details:        `{"logged_in_user":"7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b","user_id":9}`,
			UserID:         id(9),
			LoggedInUserID: id(42)},
		{ID: 307, CreatedAt: at("2026-10-07T08:00:00Z"), AuditEvent: "deleted_user_session", RequestID: "req-307",
			Details: `{"logged_in_user":"` + exportAdministratorSubject + `","reason":"admin_deleted","user_id":42,"user_session_id":9007199254740993}`,
			UserID:  id(42), LoggedInUserID: id(7)},
		{ID: 308, CreatedAt: at("2026-10-08T08:00:00Z"), AuditEvent: "remembered_browser_forgotten", RequestID: "req-308",
			Details: `{"actor_source":"sign_in","affected_count":1,"client_id":100,"initiating_user_id":88,"reason":"replaced","user_id":42}`,
			UserID:  id(42)},
	}
	return store
}

// exportAuditEvents is the document's auditEvents for exportAuditEventsDatabase, written out by
// hand from decision 2, in id order. The administrator's three rows (300, 301 and 307) say an
// administrator acted, with no loggedInUserId and no logged_in_user, the rest of their details
// kept to the digit. The sign-in on a shared browser (304) no longer names user 77. Ana's own
// actions keep whom they acted on, herself (302) or user 9 (303). The client (305) and the recover
// command (306) are no person, and stay.
const exportAuditEvents = `[
	{"id": 300, "createdAt": "2026-09-30T08:00:00Z", "auditEvent": "exported_user_data",
		"details": "{\"user_id\":42}", "requestId": "req-300", "userId": 42, "loggedInUserId": null,
		"actedByAdministrator": true},
	{"id": 301, "createdAt": "2026-10-01T08:00:00Z", "auditEvent": "updated_user_details",
		"details": "{\"user_id\":42}", "requestId": "req-301", "userId": 42, "loggedInUserId": null,
		"actedByAdministrator": true},
	{"id": 302, "createdAt": "2026-10-02T08:00:00Z", "auditEvent": "updated_user_profile",
		"details": "{\"logged_in_user\":\"7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b\",\"user_id\":42}", "requestId": "req-302",
		"userId": 42, "loggedInUserId": 42, "actedByAdministrator": false},
	{"id": 303, "createdAt": "2026-10-03T08:00:00Z", "auditEvent": "updated_user_details",
		"details": "{\"logged_in_user\":\"7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b\",\"user_id\":9}", "requestId": "req-303",
		"userId": 9, "loggedInUserId": 42, "actedByAdministrator": false},
	{"id": 304, "createdAt": "2026-10-04T08:00:00Z", "auditEvent": "cross_user_session_replaced",
		"details": "{\"client_id\":100,\"previous_session_identifier\":\"sid-77\",\"user_id\":42}", "requestId": "req-304",
		"userId": 42, "loggedInUserId": null, "actedByAdministrator": false},
	{"id": 305, "createdAt": "2026-10-05T08:00:00Z", "auditEvent": "updated_user_details",
		"details": "{\"logged_in_user\":\"provisioning-client\",\"user_id\":42}", "requestId": "req-305",
		"userId": 42, "loggedInUserId": null, "actedByAdministrator": false},
	{"id": 306, "createdAt": "2026-10-06T08:00:00Z", "auditEvent": "updated_user_permissions",
		"details": "{\"command\":\"recover\",\"user_id\":42}", "requestId": "",
		"userId": 42, "loggedInUserId": null, "actedByAdministrator": false},
	{"id": 307, "createdAt": "2026-10-07T08:00:00Z", "auditEvent": "deleted_user_session",
		"details": "{\"reason\":\"admin_deleted\",\"user_id\":42,\"user_session_id\":9007199254740993}", "requestId": "req-307",
		"userId": 42, "loggedInUserId": null, "actedByAdministrator": true},
	{"id": 308, "createdAt": "2026-10-08T08:00:00Z", "auditEvent": "remembered_browser_forgotten",
		"details": "{\"actor_source\":\"sign_in\",\"affected_count\":1,\"client_id\":100,\"reason\":\"replaced\",\"user_id\":42}", "requestId": "req-308",
		"userId": 42, "loggedInUserId": null, "actedByAdministrator": false}
]`

// The document lists every audit event about the user or made by them, in id order, each the audit
// log's entry plus actedByAdministrator (#781 decisions 2 and 3). An event another user's token
// made about the user says an administrator acted, without saying who; the other user a sign-in on
// a shared browser ended is not named; the user's own actions keep whom they acted on.
func TestHandleUserExportGet_ListsTheAuditEventsWithoutTheAdministratorsWhoActed(t *testing.T) {
	database := exportAuditEventsDatabase()

	rr, _ := serveExport(t, database, exportRequest("42", "gzip"))

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	reader, err := gzip.NewReader(bytes.NewReader(rr.Body.Bytes()))
	require.NoError(t, err)
	body, err := io.ReadAll(reader)
	require.NoError(t, err)
	assert.JSONEq(t, exportAuditEvents, exportedPart(t, body, "auditEvents"))
	assert.Equal(t, []int64{42}, database.reads["GetAuditLogsByUserID"])

	// Nothing anywhere in the document names the administrator or the other users of the browser.
	assert.NotContains(t, string(body), exportAdministratorSubject)
	assert.NotContains(t, string(body), `"loggedInUserId":7`)
	assert.NotContains(t, string(body), "previous_user_id")
	assert.NotContains(t, string(body), "77,")
	assert.NotContains(t, string(body), "initiating_user_id")
	assert.NotContains(t, string(body), ":88")
	assert.NotContains(t, string(body), "88,")
}

// A row the export must strip but cannot read as a JSON object is never sent as it is: the export
// is the API's clean 500, and records nothing. A row it need not strip is sent as stored.
func TestHandleUserExportGet_AnAuditRowItCannotStripIsAFiveHundred(t *testing.T) {
	for name, row := range map[string]record.AuditLog{
		"an administrator's": {ID: 1, AuditEvent: "updated_user_details", Details: `not json, ` + exportAdministratorSubject,
			UserID: sql.NullInt64{Int64: 42, Valid: true}, LoggedInUserID: sql.NullInt64{Int64: 7, Valid: true}},
		"a shared browser's": {ID: 1, AuditEvent: "cross_user_session_replaced", Details: `["previous_user_id", 77]`,
			UserID: sql.NullInt64{Int64: 42, Valid: true}},
		"a remembered browser replacement's": {ID: 1, AuditEvent: "remembered_browser_forgotten", Details: `["initiating_user_id", 88]`,
			UserID: sql.NullInt64{Int64: 42, Valid: true}},
	} {
		t.Run(name, func(t *testing.T) {
			logtest.CaptureSlog(t)
			database := exportDatabase()
			database.auditLogs = []record.AuditLog{row}

			rr, auditLogger := serveExport(t, database, exportRequest("42"))

			assert.Equal(t, http.StatusInternalServerError, rr.Code)
			assert.NotContains(t, rr.Body.String(), exportAdministratorSubject)
			assert.Empty(t, auditLogger.events)
		})
	}

	t.Run("a row of the user's own", func(t *testing.T) {
		database := exportDatabase()
		database.auditLogs = []record.AuditLog{{ID: 1, AuditEvent: "updated_user_profile", Details: `not json`,
			UserID: sql.NullInt64{Int64: 42, Valid: true}, LoggedInUserID: sql.NullInt64{Int64: 42, Valid: true}}}

		rr, _ := serveExport(t, database, exportRequest("42"))

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `[{"id": 1, "createdAt": "0001-01-01T00:00:00Z", "auditEvent": "updated_user_profile",
			"details": "not json", "requestId": "", "userId": 42, "loggedInUserId": 42, "actedByAdministrator": false}]`,
			exportedPart(t, rr.Body.Bytes(), "auditEvents"))
	})
}
