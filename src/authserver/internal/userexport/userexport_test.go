package userexport

import (
	"database/sql"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/rememberedbrowser"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The secrets seeded on the user below, none of which the document may carry (#781: "Nothing
// secret is in it").
const (
	seededPasswordHash       = "$2a$10$seededpasswordhashseededpasswordhashseededpasswo"
	seededOTPSecret          = "seeded-otp-secret-ciphertext"
	seededEmailCode          = "seeded-email-verification-code-ciphertext"
	seededForgotPasswordCode = "seeded-forgot-password-code-ciphertext"
	seededForgotPasswordHash = "5eededf0e9a55a0bdc0dehashofthereset0000000000000000000000000000"
)

// exportedUser is a user with every profile field set, its secrets among them.
func exportedUser() *record.User {
	at := func(s string) sql.NullTime {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			panic(err)
		}
		return sql.NullTime{Time: t, Valid: true}
	}
	return &record.User{
		ID:                             42,
		CreatedAt:                      at("2025-01-02T03:04:05Z"),
		UpdatedAt:                      at("2026-10-01T12:00:00Z"),
		Enabled:                        true,
		Subject:                        "7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b",
		Username:                       "ana",
		GivenName:                      "Ana",
		MiddleName:                     "Maria",
		FamilyName:                     "Silva",
		Nickname:                       "Aninha",
		Website:                        "https://ana.example.com",
		Gender:                         "female",
		Email:                          "ana.silva@example.com",
		EmailVerified:                  true,
		EmailVerificationCodeEncrypted: []byte(seededEmailCode),
		EmailVerificationCodeIssuedAt:  at("2026-10-01T12:00:00Z"),
		ZoneInfoCountryName:            "Brazil",
		ZoneInfo:                       "America/Sao_Paulo",
		Locale:                         "pt-BR",
		PageLanguage:                   "pt",
		BirthDate:                      at("1990-05-17T00:00:00Z"),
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
		PasswordHash:                   seededPasswordHash,
		OTPSecretEncrypted:             []byte(seededOTPSecret),
		OTPEnabled:                     true,
		ForgotPasswordCodeEncrypted:    []byte(seededForgotPasswordCode),
		ForgotPasswordCodeIssuedAt:     at("2026-10-02T12:00:00Z"),
		ForgotPasswordCodeHash:         seededForgotPasswordHash,
		AuthStateGeneration:            3,
		LastOTPStep:                    59000000,
	}
}

// The document for the user above, written out by hand from #781 decision 3: the
// wrapper, the identifiers (the digest is `printf '%s' ana.silva@example.com | sha256sum`), the
// user as GET /api/v1/admin/users/{id} answers it, and the parts the later slices fill, empty.
const exportedUserDocument = `{
	"formatVersion": 1,
	"exportedAt": "2026-11-05T09:30:00Z",
	"issuer": "https://auth.example.com",
	"identifiers": {
		"id": 42,
		"subject": "7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b",
		"email": "ana.silva@example.com",
		"username":"ana","usernameDigest":"24d4b96f58da6d4a8512313bbd02a28ebf0ca95dec6e4c86ef78ce7f01e788ac",
 "emailDigest": "7bda2560ce1bf126ff5df73ed84b6c9f8dd6064e33fc273eb05b7761e31c2b86"
	},
	"user": {
		"id": 42,
		"createdAt": "2025-01-02T03:04:05Z",
		"updatedAt": "2026-10-01T12:00:00Z",
		"enabled": true,
		"subject": "7b0f2c4e-9d61-4a8e-b2c3-5f1e0a9d8c7b",
		"username": "ana",
		"givenName": "Ana",
		"middleName": "Maria",
		"familyName": "Silva",
		"nickname": "Aninha",
		"website": "https://ana.example.com",
		"gender": "female",
		"email": "ana.silva@example.com",
		"emailVerified": true,
		"pendingEmail": "",
		"zoneInfoCountryName": "Brazil",
		"zoneInfo": "America/Sao_Paulo",
		"locale": "pt-BR",
		"pageLanguage": "pt",
		"birthDate": "1990-05-17T00:00:00Z",
		"phoneNumberCountryUniqueId": "BRA_0",
		"phoneNumberCountryCallingCode": "+55",
		"phoneNumber": "11 91234-5678",
		"phoneNumberVerified": true,
		"addressLine1": "Rua das Flores 10",
		"addressLine2": "Apto 3",
		"addressLocality": "São Paulo",
		"addressRegion": "SP",
		"addressPostalCode": "01000-000",
		"addressCountry": "Brazil",
		"otpEnabled": true,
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

func TestBuild_TheWrapperTheIdentifiersAndTheUser(t *testing.T) {
	exportedAt := time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC)

	document, err := Build(exportedUser(), Parts{}, "https://auth.example.com", exportedAt)
	require.NoError(t, err)

	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	assert.JSONEq(t, exportedUserDocument, string(encoded))
}

// The user projection inside the export carries pendingEmail while the change is live at
// exportedAt (up to 24 hours from its latest code), and "" once it has lapsed or has no date
// (#947 decisions 3, 4 and 5).
func TestBuild_IncludesLivePendingEmailAndOmitsLapsed(t *testing.T) {
	exportedAt := time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC)

	for _, tc := range []struct {
		name     string
		issuedAt sql.NullTime
		want     string
	}{
		{
			name:     "live at exact 24-hour boundary",
			issuedAt: sql.NullTime{Time: exportedAt.Add(-24 * time.Hour), Valid: true},
			want:     "ana.new@example.com",
		},
		{
			name:     "lapsed past 24 hours",
			issuedAt: sql.NullTime{Time: exportedAt.Add(-24*time.Hour - time.Second), Valid: true},
			want:     "",
		},
		{
			name:     "no issued-at date",
			issuedAt: sql.NullTime{},
			want:     "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := exportedUser()
			u.PendingEmail = sql.NullString{String: "ana.new@example.com", Valid: true}
			u.EmailVerificationCodeIssuedAt = tc.issuedAt

			document, err := Build(u, Parts{}, "https://auth.example.com", exportedAt)
			require.NoError(t, err)

			assert.Equal(t, tc.want, document.User.PendingEmail)

			encoded, err := json.Marshal(document)
			require.NoError(t, err)
			var parsed struct {
				User map[string]any `json:"user"`
			}
			require.NoError(t, json.Unmarshal(encoded, &parsed))
			assert.Equal(t, tc.want, parsed.User["pendingEmail"])
		})
	}
}

// exportedAt is an instant: one taken in another zone is written in UTC, as the file name's date
// is (decision 6).
func TestBuild_ExportedAtIsWrittenInUTC(t *testing.T) {
	saoPaulo := time.FixedZone("BRT", -3*60*60)

	document, err := Build(exportedUser(), Parts{}, "https://auth.example.com", time.Date(2026, 11, 5, 22, 15, 0, 0, saoPaulo))
	require.NoError(t, err)

	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	var parts map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &parts))
	assert.JSONEq(t, `"2026-11-06T01:15:00Z"`, string(parts["exportedAt"]))
}

// A user with no birth date or timestamps has those as null, as GET /api/v1/admin/users/{id}
// answers them, and an empty list is [] rather than null, so a reader never tells "none" from
// "not read".
func TestBuild_AnEmptyListIsNeverNull(t *testing.T) {
	document, err := Build(&record.User{ID: 7, Subject: "s", Email: "e@example.com"}, Parts{}, "https://auth.example.com",
		time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC))
	require.NoError(t, err)

	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	var parts map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &parts))
	for _, list := range []string{"attributes", "groups", "permissions", "roles", "consents", "sessions",
		"rememberedBrowsers", "refreshTokens", "legalDocumentAcceptances", "auditEvents"} {
		assert.JSONEq(t, `[]`, string(parts[list]), list)
	}
	assert.JSONEq(t, `null`, string(parts["profilePicture"]))

	var user map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(parts["user"], &user))
	for _, field := range []string{"createdAt", "updatedAt", "birthDate"} {
		assert.JSONEq(t, `null`, string(user[field]), field)
	}
}

// Nothing secret is in the document: no password hash, two-factor secret, pending code or code
// hash, and no field that would carry one.
func TestBuild_CarriesNoSecret(t *testing.T) {
	document, err := Build(exportedUser(), Parts{}, "https://auth.example.com", time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC))
	require.NoError(t, err)

	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	body := string(encoded)
	for _, secret := range []string{seededPasswordHash, seededOTPSecret, seededEmailCode,
		seededForgotPasswordCode, seededForgotPasswordHash} {
		assert.NotContains(t, body, secret)
	}
	lowered := strings.ToLower(body)
	for _, key := range []string{"password", "otpsecret", "verificationcode", "forgotpassword", "authstategeneration", "lastotpstep"} {
		assert.NotContains(t, lowered, key)
	}
}

// The file is named user-<id>-<date>.json, the date being exportedAt's in UTC (decision 6).
func TestFileName_IsTheUserIDAndTheUTCDate(t *testing.T) {
	saoPaulo := time.FixedZone("BRT", -3*60*60)
	for _, c := range []struct {
		name       string
		userID     int64
		exportedAt time.Time
		want       string
	}{
		{"the example in #781", 42, time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC), "user-42-2026-11-05.json"},
		{"late in the day west of UTC is the next UTC day", 7, time.Date(2026, 12, 31, 22, 0, 0, 0, saoPaulo), "user-7-2027-01-01.json"},
		{"a single-digit month and day", 1, time.Date(2026, 3, 4, 0, 0, 0, 0, time.UTC), "user-1-2026-03-04.json"},
	} {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, FileName(c.userID, c.exportedAt))
		})
	}
}

// The parts for the attribute rule (#782 decision 8): the user's own attributes and a group's, one
// of each flag combination, a group whose only attribute no app receives, a permission the first
// group gives and one granted directly.
func releasedAttributesParts() Parts {
	return Parts{
		Attributes: []api.UserAttributeResponse{
			{ID: 13, Key: "both_flags", Value: "b", IncludeInIDToken: true, IncludeInAccessToken: true, UserID: 42},
			{ID: 12, Key: "access_token_only", Value: "a", IncludeInAccessToken: true, UserID: 42},
			{ID: 11, Key: "id_token_only", Value: "i", IncludeInIDToken: true, UserID: 42},
			{ID: 10, Key: "administrators_note", Value: "slow to answer email", UserID: 42},
		},
		Groups: []Group{
			{
				GroupResponse: api.GroupResponse{ID: 5, GroupIdentifier: "sales", Description: "Sales team"},
				Attributes: []api.GroupAttributeResponse{
					{ID: 33, Key: "group_both_flags", Value: "gb", IncludeInIDToken: true, IncludeInAccessToken: true, GroupID: 5},
					{ID: 32, Key: "group_access_token_only", Value: "ga", IncludeInAccessToken: true, GroupID: 5},
					{ID: 31, Key: "group_id_token_only", Value: "gi", IncludeInIDToken: true, GroupID: 5},
					{ID: 30, Key: "group_note", Value: "under review", GroupID: 5},
				},
				Permissions: []api.PermissionResponse{
					{ID: 20, PermissionIdentifier: "orders:read", Description: "Read orders", ResourceID: 3,
						Resource: api.ResourceResponse{ID: 3, ResourceIdentifier: "orders-api", Description: "Orders API"}},
				},
			},
			{
				GroupResponse: api.GroupResponse{ID: 8, GroupIdentifier: "auditors", Description: "Auditors"},
				Attributes: []api.GroupAttributeResponse{
					{ID: 34, Key: "auditors_note", Value: "temporary", GroupID: 8},
				},
				Permissions: []api.PermissionResponse{},
			},
		},
		Permissions: []api.PermissionResponse{
			{ID: 22, PermissionIdentifier: "orders:export", Description: "Export orders", ResourceID: 3,
				Resource: api.ResourceResponse{ID: 3, ResourceIdentifier: "orders-api", Description: "Orders API"}},
		},
	}
}

// The attributes, groups and permissions for releasedAttributesParts, written out by hand: every
// attribute with a flag on, each group whole but for its attributes no app receives, and every
// permission.
const releasedAttributesDocument = `{
	"attributes": [
		{"id": 11, "createdAt": null, "updatedAt": null, "key": "id_token_only", "value": "i",
			"includeInIdToken": true, "includeInAccessToken": false, "userId": 42},
		{"id": 12, "createdAt": null, "updatedAt": null, "key": "access_token_only", "value": "a",
			"includeInIdToken": false, "includeInAccessToken": true, "userId": 42},
		{"id": 13, "createdAt": null, "updatedAt": null, "key": "both_flags", "value": "b",
			"includeInIdToken": true, "includeInAccessToken": true, "userId": 42}
	],
	"groups": [
		{"id": 5, "createdAt": null, "updatedAt": null, "groupIdentifier": "sales", "description": "Sales team",
			"includeInIdToken": false, "includeInAccessToken": false, "memberCount": 0, "clientMemberCount": 0,
			"attributes": [
				{"id": 31, "createdAt": null, "updatedAt": null, "key": "group_id_token_only", "value": "gi",
					"includeInIdToken": true, "includeInAccessToken": false, "groupId": 5},
				{"id": 32, "createdAt": null, "updatedAt": null, "key": "group_access_token_only", "value": "ga",
					"includeInIdToken": false, "includeInAccessToken": true, "groupId": 5},
				{"id": 33, "createdAt": null, "updatedAt": null, "key": "group_both_flags", "value": "gb",
					"includeInIdToken": true, "includeInAccessToken": true, "groupId": 5}
			],
			"permissions": [
				{"id": 20, "permissionIdentifier": "orders:read", "description": "Read orders", "resourceId": 3,
					"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
			],
			"roles": []},
		{"id": 8, "createdAt": null, "updatedAt": null, "groupIdentifier": "auditors", "description": "Auditors",
			"includeInIdToken": false, "includeInAccessToken": false, "memberCount": 0, "clientMemberCount": 0,
			"attributes": [], "permissions": [], "roles": []}
	],
	"permissions": [
		{"id": 22, "permissionIdentifier": "orders:export", "description": "Export orders", "resourceId": 3,
			"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
	],
	"roles": []
}`

// Neither download holds an attribute no app receives (#782 decision 8): the user's own attributes
// and each group's whose Include in ID token and Include in access token are both off are left out,
// and one with either flag on is kept. Groups and permissions, direct and through a group, are kept
// in full, a group with no attribute left included, and the format version stays 1.
func TestBuild_LeavesOutTheAttributesNoAppReceives(t *testing.T) {
	document, err := Build(exportedUser(), releasedAttributesParts(), "https://auth.example.com",
		time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC))
	require.NoError(t, err)

	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	var parts map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &parts))
	picked := map[string]json.RawMessage{}
	for _, key := range []string{"attributes", "groups", "permissions", "roles"} {
		picked[key] = parts[key]
	}
	got, err := json.Marshal(picked)
	require.NoError(t, err)
	assert.JSONEq(t, releasedAttributesDocument, string(got))
	assert.JSONEq(t, `1`, string(parts["formatVersion"]))

	body := string(encoded)
	for _, left := range []string{"administrators_note", "slow to answer email", "group_note", "under review",
		"auditors_note", "temporary"} {
		assert.NotContains(t, body, left)
	}
}

// The export carries the user's direct roles at top level beside direct permissions and each
// group's roles beside the group's own permissions, in role id order with each role's permissions
// in permission id order (#1116 decision 24). Each role carries only its identifier, description
// and permissions: not its row id, timestamps, holder counts or token switches. Empty role lists
// and empty role permission lists are [], never null, and the format version stays 1.
func TestBuild_IncludesDirectAndGroupRolesWithIdentifierDescriptionAndPermissionsOnly(t *testing.T) {
	at := func(s string) sql.NullTime {
		parsed, err := time.Parse(time.RFC3339, s)
		require.NoError(t, err)
		return sql.NullTime{Time: parsed, Valid: true}
	}
	ordersAPI := record.Resource{ID: 3, ResourceIdentifier: "orders-api", Description: "Orders API"}
	permRead := record.Permission{ID: 20, PermissionIdentifier: "orders:read", Description: "Read orders", ResourceID: 3, Resource: ordersAPI}
	permApprove := record.Permission{ID: 21, PermissionIdentifier: "orders:approve", Description: "Approve orders", ResourceID: 3, Resource: ordersAPI}
	permAudit := record.Permission{ID: 22, PermissionIdentifier: "orders:audit", Description: "Audit orders", ResourceID: 3, Resource: ordersAPI}

	approver := record.Role{
		ID:                   50,
		CreatedAt:            at("2025-04-01T00:00:00Z"),
		UpdatedAt:            at("2025-05-01T00:00:00Z"),
		RoleIdentifier:       "order-approver",
		Description:          "Approves orders",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		Permissions:          []record.Permission{permApprove, permRead},
	}
	emptyRole := record.Role{
		ID:                   55,
		CreatedAt:            at("2025-04-02T00:00:00Z"),
		RoleIdentifier:       "empty-role",
		Description:          "Has no permissions",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}
	auditor := record.Role{
		ID:                   40,
		CreatedAt:            at("2025-03-01T00:00:00Z"),
		RoleIdentifier:       "order-auditor",
		Description:          "Audits orders",
		IncludeInIDToken:     false,
		IncludeInAccessToken: true,
		Permissions:          []record.Permission{permAudit},
	}

	inputDirectRoles := []record.Role{emptyRole, approver}
	inputGroupRoles := []record.Role{approver, auditor}
	parts := Parts{
		Roles: inputDirectRoles,
		Groups: []Group{
			{
				GroupResponse: api.GroupResponse{ID: 8, GroupIdentifier: "reviewers", Description: "Reviewers"},
			},
			{
				GroupResponse: api.GroupResponse{ID: 5, GroupIdentifier: "sales", Description: "Sales team"},
				Roles:         inputGroupRoles,
			},
		},
	}

	document, err := Build(exportedUser(), parts, "https://auth.example.com", time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC))
	require.NoError(t, err)

	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &fields))

	assert.JSONEq(t, `1`, string(fields["formatVersion"]))
	assert.JSONEq(t, `[
		{
			"roleIdentifier": "order-approver",
			"description": "Approves orders",
			"permissions": [
				{"id": 20, "permissionIdentifier": "orders:read", "description": "Read orders", "resourceId": 3,
					"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}},
				{"id": 21, "permissionIdentifier": "orders:approve", "description": "Approve orders", "resourceId": 3,
					"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
			]
		},
		{
			"roleIdentifier": "empty-role",
			"description": "Has no permissions",
			"permissions": []
		}
	]`, string(fields["roles"]))

	assert.JSONEq(t, `[
		{
			"id": 5, "createdAt": null, "updatedAt": null, "groupIdentifier": "sales", "description": "Sales team",
			"includeInIdToken": false, "includeInAccessToken": false, "memberCount": 0, "clientMemberCount": 0,
			"attributes": [], "permissions": [],
			"roles": [
				{
					"roleIdentifier": "order-auditor",
					"description": "Audits orders",
					"permissions": [
						{"id": 22, "permissionIdentifier": "orders:audit", "description": "Audit orders", "resourceId": 3,
							"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
					]
				},
				{
					"roleIdentifier": "order-approver",
					"description": "Approves orders",
					"permissions": [
						{"id": 20, "permissionIdentifier": "orders:read", "description": "Read orders", "resourceId": 3,
							"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}},
						{"id": 21, "permissionIdentifier": "orders:approve", "description": "Approve orders", "resourceId": 3,
							"resource": {"id": 3, "resourceIdentifier": "orders-api", "description": "Orders API", "isSystemLevelResource": false}}
					]
				}
			]
		},
		{
			"id": 8, "createdAt": null, "updatedAt": null, "groupIdentifier": "reviewers", "description": "Reviewers",
			"includeInIdToken": false, "includeInAccessToken": false, "memberCount": 0, "clientMemberCount": 0,
			"attributes": [], "permissions": [], "roles": []
		}
	]`, string(fields["groups"]))

	// Input slices keep their original order: Build sorts copies.
	assert.Equal(t, int64(55), inputDirectRoles[0].ID)
	assert.Equal(t, int64(50), inputGroupRoles[0].ID)
	assert.Equal(t, int64(21), approver.Permissions[0].ID)
}

// Build strips initiating_user_id from remembered_browser_forgotten audit events in downloads,
// preserves existing administrator redaction when an administrator acted on the event, leaves
// creation, use and unrelated audit history intact, and fails closed when a
// remembered_browser_forgotten row's details cannot be parsed as a JSON object (#1170 decisions 5
// and 12, #1172 decision 9).
func TestBuild_StripsInitiatingUserIDFromRememberedBrowserForgottenAndPreservesActorRedaction(t *testing.T) {
	exportedAt := time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC)
	at := func(s string) time.Time {
		parsed, err := time.Parse(time.RFC3339, s)
		require.NoError(t, err)
		return parsed
	}
	id := func(n int64) sql.NullInt64 { return sql.NullInt64{Int64: n, Valid: true} }
	const adminSubject = "5d1c9e7a-3b2f-4c6d-8e9f-0a1b2c3d4e5f"

	t.Run("strips initiating_user_id and preserves other details, administrator redaction and unrelated history", func(t *testing.T) {
		parts := Parts{
			AuditEvents: []record.AuditLog{
				{
					ID:             405,
					CreatedAt:      at("2026-10-12T08:00:00Z"),
					AuditEvent:     "remembered_browser_forgotten",
					RequestID:      "req-405",
					Details:        `{"actor_source":"administrator","affected_count":2,"logged_in_user":"` + adminSubject + `","reason":"forgotten_all","user_id":42}`,
					UserID:         id(42),
					LoggedInUserID: id(7),
				},
				{
					ID:         401,
					CreatedAt:  at("2026-10-08T08:00:00Z"),
					AuditEvent: "remembered_browser_created",
					RequestID:  "req-401",
					Details:    `{"actor_source":"sign_in","affected_count":1,"client_id":100,"reason":"opt_in","user_id":42}`,
					UserID:     id(42),
				},
				{
					ID:         402,
					CreatedAt:  at("2026-10-09T08:00:00Z"),
					AuditEvent: "remembered_browser_used",
					RequestID:  "req-402",
					Details:    `{"actor_source":"sign_in","affected_count":1,"client_id":100,"reason":"code_skipped","user_id":42}`,
					UserID:     id(42),
				},
				{
					ID:         403,
					CreatedAt:  at("2026-10-10T08:00:00Z"),
					AuditEvent: "remembered_browser_forgotten",
					RequestID:  "req-403",
					Details:    `{"actor_source":"sign_in","affected_count":1,"client_id":100,"initiating_user_id":88,"reason":"replaced","user_id":42}`,
					UserID:     id(42),
				},
				{
					ID:         404,
					CreatedAt:  at("2026-10-11T08:00:00Z"),
					AuditEvent: "remembered_browser_forgotten",
					RequestID:  "req-404",
					Details:    `{"actor_source":"sign_in","affected_count":2,"client_id":100,"reason":"evicted","user_id":42}`,
					UserID:     id(42),
				},
				{
					ID:         406,
					CreatedAt:  at("2026-10-13T08:00:00Z"),
					AuditEvent: "auth_success_pwd",
					RequestID:  "req-406",
					Details:    `{"user_id":42}`,
					UserID:     id(42),
				},
			},
		}

		document, err := Build(exportedUser(), parts, "https://auth.example.com", exportedAt)
		require.NoError(t, err)

		encoded, err := json.Marshal(document)
		require.NoError(t, err)
		var fields map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(encoded, &fields))

		assert.JSONEq(t, `[
			{"id": 401, "createdAt": "2026-10-08T08:00:00Z", "auditEvent": "remembered_browser_created",
				"details": "{\"actor_source\":\"sign_in\",\"affected_count\":1,\"client_id\":100,\"reason\":\"opt_in\",\"user_id\":42}",
				"requestId": "req-401", "userId": 42, "loggedInUserId": null, "actedByAdministrator": false},
			{"id": 402, "createdAt": "2026-10-09T08:00:00Z", "auditEvent": "remembered_browser_used",
				"details": "{\"actor_source\":\"sign_in\",\"affected_count\":1,\"client_id\":100,\"reason\":\"code_skipped\",\"user_id\":42}",
				"requestId": "req-402", "userId": 42, "loggedInUserId": null, "actedByAdministrator": false},
			{"id": 403, "createdAt": "2026-10-10T08:00:00Z", "auditEvent": "remembered_browser_forgotten",
				"details": "{\"actor_source\":\"sign_in\",\"affected_count\":1,\"client_id\":100,\"reason\":\"replaced\",\"user_id\":42}",
				"requestId": "req-403", "userId": 42, "loggedInUserId": null, "actedByAdministrator": false},
			{"id": 404, "createdAt": "2026-10-11T08:00:00Z", "auditEvent": "remembered_browser_forgotten",
				"details": "{\"actor_source\":\"sign_in\",\"affected_count\":2,\"client_id\":100,\"reason\":\"evicted\",\"user_id\":42}",
				"requestId": "req-404", "userId": 42, "loggedInUserId": null, "actedByAdministrator": false},
			{"id": 405, "createdAt": "2026-10-12T08:00:00Z", "auditEvent": "remembered_browser_forgotten",
				"details": "{\"actor_source\":\"administrator\",\"affected_count\":2,\"reason\":\"forgotten_all\",\"user_id\":42}",
				"requestId": "req-405", "userId": 42, "loggedInUserId": null, "actedByAdministrator": true},
			{"id": 406, "createdAt": "2026-10-13T08:00:00Z", "auditEvent": "auth_success_pwd",
				"details": "{\"user_id\":42}",
				"requestId": "req-406", "userId": 42, "loggedInUserId": null, "actedByAdministrator": false}
		]`, string(fields["auditEvents"]))

		body := string(encoded)
		assert.NotContains(t, body, "initiating_user_id")
		assert.NotContains(t, string(fields["auditEvents"]), "88")
		assert.NotContains(t, body, adminSubject)
	})

	t.Run("non-object details on remembered_browser_forgotten fails closed", func(t *testing.T) {
		for _, badDetails := range []string{`not json`, `["initiating_user_id", 88]`, `null`} {
			_, err := Build(exportedUser(), Parts{
				AuditEvents: []record.AuditLog{{
					ID:         407,
					AuditEvent: "remembered_browser_forgotten",
					Details:    badDetails,
					UserID:     id(42),
				}},
			}, "https://auth.example.com", exportedAt)
			require.Error(t, err, "details %q must fail closed", badDetails)
		}
	})
}

// Exported remembered browsers carry only the five display fields (omitting managementId), preserve
// the trusted projection's ascending numeric ID order, normalize timestamps to UTC, keep nil
// lastUsedAt as explicit null, and leave formatVersion at 1 (#1170 decisions 6 and 13).
func TestBuild_IncludesRememberedBrowsersWithFiveDisplayFieldsAndPreservesOrder(t *testing.T) {
	saoPaulo := time.FixedZone("BRT", -3*60*60)
	lastUsed := time.Date(2026, 11, 4, 15, 30, 0, 0, saoPaulo) // 18:30:00Z
	parts := Parts{
		RememberedBrowsers: []rememberedbrowser.ActiveEntry{
			{
				ManagementID: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				BrowserName:  "Chrome 131",
				BrowserOS:    "macOS",
				CreatedAt:    time.Date(2026, 11, 3, 12, 0, 0, 500_000_000, saoPaulo), // 15:00:00.5Z (newer)
				LastUsedAt:   &lastUsed,
				ExpiresAt:    time.Date(2026, 12, 3, 15, 0, 0, 500_000_000, time.UTC),
			},
			{
				ManagementID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				BrowserName:  "Firefox 132",
				BrowserOS:    "Linux",
				CreatedAt:    time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC), // older, second in input order
				LastUsedAt:   nil,
				ExpiresAt:    time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC),
			},
		},
	}

	document, err := Build(exportedUser(), parts, "https://auth.example.com", time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC))
	require.NoError(t, err)

	encoded, err := json.Marshal(document)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(encoded, &fields))

	assert.JSONEq(t, `1`, string(fields["formatVersion"]))
	assert.JSONEq(t, `[
		{"browserName": "Chrome 131", "browserOS": "macOS", "createdAt": "2026-11-03T15:00:00.5Z",
			"lastUsedAt": "2026-11-04T18:30:00Z", "expiresAt": "2026-12-03T15:00:00.5Z"},
		{"browserName": "Firefox 132", "browserOS": "Linux", "createdAt": "2026-11-01T08:00:00Z",
			"lastUsedAt": null, "expiresAt": "2026-12-01T08:00:00Z"}
	]`, string(fields["rememberedBrowsers"]))
	body := string(encoded)
	assert.NotContains(t, body, "managementId")
	assert.NotContains(t, body, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	assert.NotContains(t, body, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
}
