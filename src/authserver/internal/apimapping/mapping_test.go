package apimapping

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// Sensitive-field exclusion
//
// record.User carries secrets that must never reach an API client: the password
// hash, the TOTP seed (plaintext and encrypted), and the email / phone /
// forgot-password verification codes. ToUserResponse deliberately omits all of
// them. Nothing else in the codebase enforces that, so the two tests below do:
// one guards the response struct's shape, the other guards the mapper's output.
// =============================================================================

// sensitiveUserFields are the record.User fields that must never be exposed
// through api.UserResponse, by field name or by JSON key.
// OTPSecret is still listed though record.User no longer declares it: migration 000048 dropped
// the column (#98), and the claim here is about the RESPONSE, which must never grow a key by that
// name either. The two phone verification fields stay listed on the same reasoning, though 000059
// dropped their columns (#471).
var sensitiveUserFields = []string{
	"PasswordHash",
	"OTPSecret",
	"OTPSecretEncrypted",
	"EmailVerificationCodeEncrypted",
	"EmailVerificationCodeIssuedAt",
	"PhoneNumberVerificationCodeEncrypted",
	"PhoneNumberVerificationCodeIssuedAt",
	"ForgotPasswordCodeEncrypted",
	"ForgotPasswordCodeIssuedAt",
	"OTPEnrollmentSecretEncrypted",
	"OTPEnrollmentIssuedAt",
}

// This catches a sensitive field being added to api.UserResponse even before any
// mapper populates it, which a value-based test alone would miss.
func TestUserResponse_StructHasNoSensitiveFields(t *testing.T) {
	responseType := reflect.TypeOf(api.UserResponse{})

	for i := 0; i < responseType.NumField(); i++ {
		field := responseType.Field(i)
		jsonKey := strings.Split(field.Tag.Get("json"), ",")[0]

		for _, forbidden := range sensitiveUserFields {
			assert.NotEqual(t, forbidden, field.Name,
				"api.UserResponse must not expose the sensitive field %q", forbidden)
			assert.NotEqual(t, strings.ToLower(forbidden), strings.ToLower(jsonKey),
				"api.UserResponse must not expose a JSON key for the sensitive field %q", forbidden)
		}
	}
}

// A user fully populated with recognizable secrets must serialize without any
// trace of them.
func TestToUserResponse_DoesNotLeakSecrets(t *testing.T) {
	otpSecretEncrypted := []byte("SENTINEL-otp-secret-encrypted")
	emailCodeEncrypted := []byte("SENTINEL-email-verification-code")
	forgotCodeEncrypted := []byte("SENTINEL-forgot-password-code")
	otpEnrollmentEncrypted := []byte("SENTINEL-otp-enrollment-key-url")

	user := &record.User{
		ID:                             1,
		Email:                          "user@example.com",
		PasswordHash:                   "SENTINEL-password-hash",
		OTPSecretEncrypted:             otpSecretEncrypted,
		EmailVerificationCodeEncrypted: emailCodeEncrypted,
		EmailVerificationCodeIssuedAt:  sql.NullTime{Time: time.Now(), Valid: true},
		ForgotPasswordCodeEncrypted:    forgotCodeEncrypted,
		ForgotPasswordCodeIssuedAt:     sql.NullTime{Time: time.Now(), Valid: true},
		OTPEnrollmentSecretEncrypted:   otpEnrollmentEncrypted,
		OTPEnrollmentIssuedAt:          sql.NullTime{Time: time.Now(), Valid: true},
	}

	resp := ToUserResponse(user)
	assert.NotNil(t, resp)

	marshalled, err := json.Marshal(resp)
	require.NoError(t, err)
	payload := string(marshalled)

	// Plaintext secrets.
	assert.NotContains(t, payload, "SENTINEL-password-hash")

	// Byte-slice secrets would serialize as base64, so check that encoding too.
	for _, secret := range [][]byte{otpSecretEncrypted, emailCodeEncrypted, forgotCodeEncrypted,
		otpEnrollmentEncrypted} {
		assert.NotContains(t, payload, string(secret))
		assert.NotContains(t, payload, base64.StdEncoding.EncodeToString(secret))
	}

	// And no key named after any of them.
	var asMap map[string]any
	require.NoError(t, json.Unmarshal(marshalled, &asMap))
	for key := range asMap {
		for _, forbidden := range sensitiveUserFields {
			assert.NotEqual(t, strings.ToLower(forbidden), strings.ToLower(key),
				"serialized user must not contain a %q key", forbidden)
		}
	}

	// The non-sensitive data is still there, so this is not passing by mapping nothing.
	assert.Equal(t, "user@example.com", resp.Email)
}

// ClientResponse carries no secret: it is answered by GET /clients/{id}/secret alone (#402
// decision 8, #403), so neither the encrypted column nor a clientSecret key reaches the client
// detail or the list.
func TestToClientResponse_CarriesNoClientSecret(t *testing.T) {
	client := &record.Client{
		ID:                    1,
		ClientIdentifier:      "some-client",
		ClientSecretEncrypted: []byte("SENTINEL-client-secret-encrypted"),
		Enabled:               true,
	}

	resp := ToClientResponse(context.Background(), client)
	assert.NotNil(t, resp)

	marshalled, err := json.Marshal(resp)
	require.NoError(t, err)
	payload := string(marshalled)

	assert.NotContains(t, payload, "SENTINEL-client-secret-encrypted")
	assert.NotContains(t, payload, base64.StdEncoding.EncodeToString(client.ClientSecretEncrypted))
	assert.NotContains(t, payload, "clientSecret")
}

// =============================================================================
// ToUserResponse field mapping
// =============================================================================

func TestToUserResponse_MapsAllFields(t *testing.T) {
	createdAt := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	updatedAt := time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC)
	birthDate := time.Date(1990, 5, 15, 0, 0, 0, 0, time.UTC)
	subject := fake.UUID()

	user := &record.User{
		ID:                            7,
		CreatedAt:                     sql.NullTime{Time: createdAt, Valid: true},
		UpdatedAt:                     sql.NullTime{Time: updatedAt, Valid: true},
		Enabled:                       true,
		Subject:                       subject,
		Username:                      "jdoe",
		GivenName:                     "Jane",
		MiddleName:                    "Q",
		FamilyName:                    "Doe",
		Nickname:                      "jd",
		Website:                       "https://example.com",
		Gender:                        "female",
		Email:                         "jane@example.com",
		EmailVerified:                 true,
		EmailVerificationCodeIssuedAt: sql.NullTime{Time: time.Now().UTC().Add(-time.Hour), Valid: true},
		PendingEmail:                  sql.NullString{String: "jane.new@example.com", Valid: true},
		ZoneInfoCountryName:           "Brazil",
		ZoneInfo:                      "America/Sao_Paulo",
		Locale:                        "pt-BR",
		PageLanguage:                  "fr",
		BirthDate:                     sql.NullTime{Time: birthDate, Valid: true},
		PhoneNumberCountryUniqueID:    "BRA_0",
		PhoneNumberCountryCallingCode: "55",
		PhoneNumber:                   "11999999999",
		PhoneNumberVerified:           true,
		AddressLine1:                  "Rua A, 1",
		AddressLine2:                  "Apto 2",
		AddressLocality:               "Sao Paulo",
		AddressRegion:                 "SP",
		AddressPostalCode:             "01000-000",
		AddressCountry:                "BR",
		OTPEnabled:                    true,
		Groups:                        []record.Group{{ID: 1, GroupIdentifier: "admins"}},
		Permissions:                   []record.Permission{{ID: 2, PermissionIdentifier: "read"}},
		Attributes:                    []record.UserAttribute{{ID: 3, Key: "k", Value: "v"}},
	}

	resp := ToUserResponse(user)

	assert.Equal(t, int64(7), resp.ID)
	assert.Equal(t, &createdAt, resp.CreatedAt)
	assert.Equal(t, &updatedAt, resp.UpdatedAt)
	assert.True(t, resp.Enabled)
	assert.Equal(t, subject, resp.Subject)
	assert.Equal(t, "jdoe", resp.Username)
	assert.Equal(t, "Jane", resp.GivenName)
	assert.Equal(t, "Q", resp.MiddleName)
	assert.Equal(t, "Doe", resp.FamilyName)
	assert.Equal(t, "jd", resp.Nickname)
	assert.Equal(t, "https://example.com", resp.Website)
	assert.Equal(t, "female", resp.Gender)
	assert.Equal(t, "jane@example.com", resp.Email)
	assert.True(t, resp.EmailVerified)
	assert.Equal(t, "jane.new@example.com", resp.PendingEmail)
	assert.Equal(t, "Brazil", resp.ZoneInfoCountryName)
	assert.Equal(t, "America/Sao_Paulo", resp.ZoneInfo)
	assert.Equal(t, "pt-BR", resp.Locale)
	assert.Equal(t, "fr", resp.PageLanguage)
	assert.Equal(t, &birthDate, resp.BirthDate)
	assert.Equal(t, "BRA_0", resp.PhoneNumberCountryUniqueID)
	assert.Equal(t, "55", resp.PhoneNumberCountryCallingCode)
	assert.Equal(t, "11999999999", resp.PhoneNumber)
	assert.True(t, resp.PhoneNumberVerified)
	assert.Equal(t, "Rua A, 1", resp.AddressLine1)
	assert.Equal(t, "Apto 2", resp.AddressLine2)
	assert.Equal(t, "Sao Paulo", resp.AddressLocality)
	assert.Equal(t, "SP", resp.AddressRegion)
	assert.Equal(t, "01000-000", resp.AddressPostalCode)
	assert.Equal(t, "BR", resp.AddressCountry)
	assert.True(t, resp.OTPEnabled)
	// The fixture above loads Groups, Permissions and Attributes on the model on purpose: none of
	// the three is a field of UserResponse any more, so what is pinned here is that a loaded
	// collection changes nothing about the response. wire_json_test.go owns the same fact as
	// bytes, naming the three keys it refuses to find (#350).
}

// otpAuthenticatorDisabled says the authenticator is on and refusing every code because the
// consecutive-failure count reached its limit, which otpEnabled alone does not (#489). A count left
// at the limit after the authenticator was removed disables nothing, so it reads false.
func TestToUserResponse_OTPAuthenticatorDisabled(t *testing.T) {
	for _, tc := range []struct {
		name       string
		otpEnabled bool
		failures   int64
		want       bool
	}{
		{name: "on, under the limit", otpEnabled: true, failures: record.OTPConsecutiveFailureLimit - 1, want: false},
		{name: "on, at the limit", otpEnabled: true, failures: record.OTPConsecutiveFailureLimit, want: true},
		{name: "removed, the count left at the limit", otpEnabled: false,
			failures: record.OTPConsecutiveFailureLimit, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := ToUserResponse(&record.User{ID: 1, OTPEnabled: tc.otpEnabled, OTPConsecutiveFailures: tc.failures})
			assert.Equal(t, tc.want, resp.OTPAuthenticatorDisabled)
			assert.Equal(t, tc.otpEnabled, resp.OTPEnabled)
		})
	}
}

// pendingEmail carries the pending address while its latest verification code is at most 24 hours
// old, and "" when there is none, when it has no date, or once the change has lapsed (#947
// decisions 4 and 5). The key is always present in JSON, never omitted.
func TestToUserResponse_PendingEmail(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name         string
		pendingEmail sql.NullString
		issuedAt     sql.NullTime
		want         string
	}{
		{
			name:         "absent",
			pendingEmail: sql.NullString{},
			issuedAt:     sql.NullTime{Time: now.Add(-time.Minute), Valid: true},
			want:         "",
		},
		{
			name:         "live within 24 hours",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-23 * time.Hour), Valid: true},
			want:         "new@example.com",
		},
		{
			name:         "exactly 24 hours old is still pending",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-24 * time.Hour), Valid: true},
			want:         "new@example.com",
		},
		{
			name:         "older than 24 hours has lapsed",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{Time: now.Add(-24*time.Hour - time.Second), Valid: true},
			want:         "",
		},
		{
			name:         "no issued-at date has lapsed",
			pendingEmail: sql.NullString{String: "new@example.com", Valid: true},
			issuedAt:     sql.NullTime{},
			want:         "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := ToUserResponseAt(&record.User{
				ID:                            1,
				Email:                         "current@example.com",
				PendingEmail:                  tc.pendingEmail,
				EmailVerificationCodeIssuedAt: tc.issuedAt,
			}, now)
			require.NotNil(t, resp)
			assert.Equal(t, tc.want, resp.PendingEmail)

			raw, err := json.Marshal(resp)
			require.NoError(t, err)
			var decoded map[string]any
			require.NoError(t, json.Unmarshal(raw, &decoded))
			got, present := decoded["pendingEmail"]
			assert.True(t, present, "pendingEmail must always be published on the wire")
			assert.Equal(t, tc.want, got)
		})
	}

	assert.Nil(t, ToUserResponseAt(nil, now))
}

// api.UserResponse.Subject was a 16-byte named type until #278, reaching JSON through that
// type's MarshalText and coming back through UnmarshalText. It is a plain string now, and the
// claim that made the swap safe is that no byte on the wire moved: the field is still the
// bare canonical 36-character spelling, unquoted-array-free and unwrapped, and openapi.yaml
// still describes it truthfully as type string, format uuid. A JSON encoder given the wrong
// type would have produced a 16-element array instead, which is what this pins.
func TestUserResponse_SubjectIsABareCanonicalString(t *testing.T) {
	const subject = "3f2a1c4e-5b6d-4e8f-9a0b-1c2d3e4f5a6b"

	encoded, err := json.Marshal(&api.UserResponse{ID: 9, Subject: subject})
	require.NoError(t, err)

	assert.Contains(t, string(encoded), `"subject":"`+subject+`"`,
		"subject must marshal as the bare 36-character string a client already parses")

	var decoded api.UserResponse
	require.NoError(t, json.Unmarshal(encoded, &decoded))
	assert.Equal(t, subject, decoded.Subject, "the wire form must round-trip unchanged")
}

func TestToUserResponses_MapsEachUserDistinctly(t *testing.T) {
	users := []record.User{
		{ID: 1, Email: "one@example.com"},
		{ID: 2, Email: "two@example.com"},
		{ID: 3, Email: "three@example.com"},
	}

	responses := ToUserResponses(users)

	assert.Len(t, responses, 3)
	assert.Equal(t, "one@example.com", responses[0].Email)
	assert.Equal(t, "two@example.com", responses[1].Email)
	assert.Equal(t, "three@example.com", responses[2].Email)
}

// =============================================================================
// Nil handling
//
// Every mapper guards against a nil input. These are one-liners individually,
// but a nil slip here is a panic in a request handler.
// =============================================================================

func TestMappers_NilInputReturnsNil(t *testing.T) {
	assert.Nil(t, ToUserResponse(nil))
	assert.Nil(t, ToUserResponses(nil))
	assert.Nil(t, ToSessionOwnerResponse(nil))
	assert.Nil(t, ToSessionOwnerResponses(nil))
	assert.Nil(t, ToUserAttributeResponse(nil))
	assert.Nil(t, ToUserAttributeResponses(nil))
	assert.Nil(t, ToUserSessionResponse(nil))
	assert.Nil(t, ToUserConsentResponse(nil))
	assert.Nil(t, ToUserConsentResponses(nil))
	assert.Nil(t, ToGroupResponse(nil, 0, 0))
	assert.Nil(t, ToGroupAttributeResponse(nil))
	assert.Nil(t, ToGroupAttributeResponses(nil))
	assert.Nil(t, ToPermissionResponse(nil))
	assert.Nil(t, ToPermissionResponses(nil))
	assert.Nil(t, ToResourcePermissionResponse(nil, nil))
	assert.Nil(t, ToResourcePermissionResponses(nil, nil))
	assert.Nil(t, ToResourceResponse(nil))
	assert.Nil(t, ToResourceResponses(nil))
	assert.Nil(t, ToClientResponse(context.Background(), nil))
}

// =============================================================================
// ToSessionOwnerResponse
// =============================================================================

// The projection is six fields, and which six is a scope decision rather than a payload one:
// the client sessions endpoint is reached with the clients scopes alone, so a field added here
// is a field a manage-clients token starts learning about everyone holding a live session on a
// client it manages. This case is written as an exhaustive key set for that reason -- it fails
// when another field appears, not merely when one of the six stops being copied (#373
// decision 12).
func TestToSessionOwnerResponse_CarriesTheSixFieldsAndNoOthers(t *testing.T) {
	resp := ToSessionOwnerResponse(&record.User{
		ID:    7,
		Email: "jane@example.com", Username: "jdoe",
		GivenName:  "Jane",
		MiddleName: "Q",
		FamilyName: "Doe",

		// Everything below is on the same row and must not reach this shape.
		Subject: fake.UUID(),

		Nickname:                      "jd",
		PhoneNumber:                   "555-0100",
		AddressLine1:                  "1 Somewhere Street",
		Locale:                        "en",
		OTPEnabled:                    true,
		BirthDate:                     sql.NullTime{Time: time.Date(1990, 5, 15, 0, 0, 0, 0, time.UTC), Valid: true},
		PendingEmail:                  sql.NullString{String: "jane.pending@example.com", Valid: true},
		EmailVerificationCodeIssuedAt: sql.NullTime{Time: time.Now().UTC(), Valid: true},
	})

	require.NotNil(t, resp)
	assert.Equal(t, api.SessionOwnerResponse{
		ID:    7,
		Email: "jane@example.com", Username: "jdoe",
		GivenName:  "Jane",
		MiddleName: "Q",
		FamilyName: "Doe",
	}, *resp)

	assert.Equal(t, 7, reflect.TypeOf(api.SessionOwnerResponse{}).NumField(),
		"api.SessionOwnerResponse gained a field: this shape is reachable with the clients "+
			"scopes alone, so widening it beyond the six display fields and callerCan (#1127 "+
			"decision 28) hands a manage-clients token more of a person's profile than the "+
			"documented scope split allows (#373 decision 12)")
}

func TestToSessionOwnerResponses_MapsEachUserDistinctly(t *testing.T) {
	resps := ToSessionOwnerResponses([]record.User{
		{ID: 1, Email: "one@example.com", GivenName: "One"},
		{ID: 2, Email: "two@example.com", GivenName: "Two"},
	})

	require.Len(t, resps, 2)
	assert.Equal(t, int64(1), resps[0].ID)
	assert.Equal(t, "one@example.com", resps[0].Email)
	assert.Equal(t, int64(2), resps[1].ID)
	assert.Equal(t, "Two", resps[1].GivenName)
}

// Nil in, nil out, as ToUserResponses does: the difference between [] and null belongs to the
// producer, which is where an empty page has to answer an empty array rather than a null one.
func TestToSessionOwnerResponses_NilAndEmpty(t *testing.T) {
	assert.Nil(t, ToSessionOwnerResponses(nil))
	assert.Equal(t, []api.SessionOwnerResponse{}, ToSessionOwnerResponses([]record.User{}))
}

// =============================================================================
// ToUserSessionResponse
// =============================================================================

func TestToUserSessionResponse_MapsFields(t *testing.T) {
	started := time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC)
	lastAccessed := time.Date(2024, 3, 1, 11, 0, 0, 0, time.UTC)
	authTime := time.Date(2024, 3, 1, 10, 0, 5, 0, time.UTC)

	session := &record.UserSession{
		ID:                3,
		SessionIdentifier: "session-abc",
		Started:           started,
		LastAccessed:      lastAccessed,
		AuthMethods:       "pwd otp",
		ACRLevel:          "urn:goiabada:level2_mandatory",
		AuthTime:          authTime,
		IPAddress:         "10.0.0.1",
		DeviceName:        "Pixel",
		DeviceType:        "mobile",
		DeviceOS:          "Android",
		UserAgent:         "Mozilla/5.0 (Linux; Android 10; K) Chrome/120.0.0.0 Mobile Safari/537.36",
		UserID:            42,
	}

	resp := ToUserSessionResponse(session)

	assert.Equal(t, int64(3), resp.ID)
	assert.Equal(t, "session-abc", resp.SessionIdentifier)
	assert.Equal(t, &started, resp.Started)
	assert.Equal(t, &lastAccessed, resp.LastAccessed)
	assert.Equal(t, "pwd otp", resp.AuthMethods)
	assert.Equal(t, "urn:goiabada:level2_mandatory", resp.ACRLevel)
	assert.Equal(t, &authTime, resp.AuthTime)
	assert.Equal(t, "10.0.0.1", resp.IPAddress)
	assert.Equal(t, "Pixel", resp.DeviceName)
	assert.Equal(t, "mobile", resp.DeviceType)
	assert.Equal(t, "Android", resp.DeviceOS)
	assert.Equal(t, "Mozilla/5.0 (Linux; Android 10; K) Chrome/120.0.0.0 Mobile Safari/537.36", resp.UserAgent)
	assert.Equal(t, int64(42), resp.UserID)
}

// The three list endpoints build every row through ToUserSessionDetailResponse, which is what
// makes isCurrent mean the same thing on all three. The table below is the whole of that
// function's judgement: everything else it returns is the base mapper's, already covered above.
func TestToUserSessionDetailResponse_IsCurrentComparesTheCallersSid(t *testing.T) {
	for _, tc := range []struct {
		name       string
		currentSid string
		want       bool
	}{
		// The empty case is not a formality: a client_credentials token and an offline grant
		// both have sid suppressed, and an empty currentSid matching an empty
		// SessionIdentifier would make every session in the list the caller's own.
		{"no sid on the token", "", false},
		{"the caller's own session", "session-abc", true},
		{"another session", "session-xyz", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detail := ToUserSessionDetailResponse(&record.UserSession{ID: 3, SessionIdentifier: "session-abc"}, nil, tc.currentSid)

			require.NotNil(t, detail)
			assert.Equal(t, tc.want, detail.IsCurrent)
		})
	}
}

// An empty session identifier is what a row would carry if the column were ever blank, and it
// must not match an empty sid either. Written separately because the case above fixes the
// identifier and varies the claim; this one fixes the claim and varies the identifier.
func TestToUserSessionDetailResponse_AnEmptySessionIdentifierIsNeverCurrent(t *testing.T) {
	detail := ToUserSessionDetailResponse(&record.UserSession{ID: 3}, nil, "")

	require.NotNil(t, detail)
	assert.False(t, detail.IsCurrent)
}

// Decision 8 (#1107): keptSignedIn is true while the session has the kept lifetimes — the
// deployment's mode is Let each user choose (ask) and the session's Stay signed in answer is yes
// (decision 3). Switching to Always or Never returns those sessions to the
// regular lifetimes, so keptSignedIn flips to false at once.
func TestToUserSessionDetailResponse_KeptSignedInFollowsModeAndSession(t *testing.T) {
	for _, tc := range []struct {
		name         string
		settings     *record.Settings
		keepSignedIn bool
		want         bool
	}{
		{"ask, ticked", &record.Settings{KeepSignedIn: record.KeepSignedInAsk}, true, true},
		{"ask, unticked", &record.Settings{KeepSignedIn: record.KeepSignedInAsk}, false, false},
		{"always, ticked", &record.Settings{KeepSignedIn: record.KeepSignedInAlways}, true, false},
		{"always, unticked", &record.Settings{KeepSignedIn: record.KeepSignedInAlways}, false, false},
		{"never, ticked", &record.Settings{KeepSignedIn: record.KeepSignedInNever}, true, false},
		{"never, unticked", &record.Settings{KeepSignedIn: record.KeepSignedInNever}, false, false},
		{"nil settings, ticked", nil, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detail := ToUserSessionDetailResponse(
				&record.UserSession{ID: 3, SessionIdentifier: "session-abc", KeepSignedIn: tc.keepSignedIn},
				tc.settings,
				"",
			)

			require.NotNil(t, detail)
			assert.Equal(t, tc.want, detail.KeptSignedIn)
		})
	}
}

func TestToUserSessionDetailResponse_ClientIdentifiersComeFromTheLoadedClients(t *testing.T) {
	for _, tc := range []struct {
		name    string
		clients []record.UserSessionClient
		want    []string
	}{
		{
			name: "loaded",
			clients: []record.UserSessionClient{
				{ClientID: 1, Client: record.Client{ID: 1, ClientIdentifier: "portal"}},
				{ClientID: 2, Client: record.Client{ID: 2, ClientIdentifier: "backoffice"}},
			},
			want: []string{"portal", "backoffice"},
		},
		// Both of these must be an empty slice and never nil: clientIdentifiers is a required
		// array in the schema, and a nil slice marshals to null, which is not an empty array
		// to anything generated from that document.
		{"empty", []record.UserSessionClient{}, []string{}},
		{"nil", nil, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			detail := ToUserSessionDetailResponse(&record.UserSession{ID: 3, Clients: tc.clients}, nil, "")

			require.NotNil(t, detail)
			require.NotNil(t, detail.ClientIdentifiers)
			assert.Equal(t, tc.want, detail.ClientIdentifiers)
		})
	}
}

// Clients carries the name a user is shown for each client, in the order of clientIdentifiers, and
// is never nil for the reason clientIdentifiers is not.
func TestToUserSessionDetailResponse_ClientsCarryTheNameUsersAreShown(t *testing.T) {
	detail := ToUserSessionDetailResponse(&record.UserSession{ID: 3, Clients: []record.UserSessionClient{
		{ClientID: 1, Client: record.Client{ID: 1, ClientIdentifier: "portal", DisplayName: "Customer portal", ShowDisplayName: true}},
		{ClientID: 2, Client: record.Client{ID: 2, ClientIdentifier: "dcr_a3f9", Description: "Payroll Portal", CreatedViaDCR: true}},
		{ClientID: 3, Client: record.Client{ID: 3, ClientIdentifier: "backoffice", DisplayName: "Back office"}},
	}}, nil, "")

	require.NotNil(t, detail)
	assert.Equal(t, []api.SessionClientResponse{
		{ClientIdentifier: "portal", Name: "Customer portal"},
		{ClientIdentifier: "dcr_a3f9", Name: "Payroll Portal", NameUnverified: true},
		{ClientIdentifier: "backoffice", Name: "backoffice"},
	}, detail.Clients)

	empty := ToUserSessionDetailResponse(&record.UserSession{ID: 3}, nil, "")
	require.NotNil(t, empty.Clients)
	assert.Empty(t, empty.Clients)
}

func TestToUserSessionDetailResponse_NilSession(t *testing.T) {
	assert.Nil(t, ToUserSessionDetailResponse(nil, &record.Settings{KeepSignedIn: record.KeepSignedInAsk}, "session-abc"))
}

// The embedded base is filled by the same mapper the single-session endpoint uses, so a field
// dropped from one is dropped from both. This asserts the promotion rather than re-asserting
// every field: TestToUserSessionResponse_MapsFields owns those.
func TestToUserSessionDetailResponse_CarriesTheBaseResponse(t *testing.T) {
	started := time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC)
	session := &record.UserSession{ID: 3, SessionIdentifier: "session-abc", Started: started, UserID: 42}

	detail := ToUserSessionDetailResponse(session, nil, "")

	require.NotNil(t, detail)
	assert.Equal(t, *ToUserSessionResponse(session), detail.UserSessionResponse)
	assert.Equal(t, int64(3), detail.ID)
	assert.Equal(t, int64(42), detail.UserID)
	assert.Equal(t, &started, detail.Started)
}

// The level2AuthConfigHasChanged field was published on both session response
// schemas and described a per-session boolean that no longer decides anything.
// It is gone from the wire, and the deletions that removed it are otherwise
// invisible to a test: TestOpenAPI_DescribesEveryAPIRoute checks no response
// body at all, so nothing else fails if the field comes back (#242).
func TestUserSessionResponses_OmitLevel2AuthConfigHasChanged(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value interface{}
	}{
		{"api.UserSessionResponse", api.UserSessionResponse{ID: 1}},
		{"api.UserSessionDetailResponse", api.UserSessionDetailResponse{UserSessionResponse: api.UserSessionResponse{ID: 1}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.value)
			assert.NoError(t, err)

			var decoded map[string]interface{}
			assert.NoError(t, json.Unmarshal(raw, &decoded))

			_, present := decoded["level2AuthConfigHasChanged"]
			assert.False(t, present, "level2AuthConfigHasChanged must not be published on %s", tc.name)
		})
	}
}

// The raw header is published as "userAgent" by both session schemas, and this is the only
// tier that can see the wire key. The integration tests decode into these same structs, so a
// tag renamed, dropped or given an omitempty would leave every one of them green while the
// console and every other client read nothing (#281, plan review finding 6).
//
// Both structs are listed because the detail form is what the three list endpoints return, and
// the wire key it publishes is the embedded one: a tag renamed on UserSessionResponse moves it on
// both at once, which is exactly the coupling worth asserting rather than assuming.
func TestUserSessionResponses_PublishUserAgent(t *testing.T) {
	const header = `Mozilla/5.0 "quoted" <angled>`

	for _, tc := range []struct {
		name  string
		value interface{}
	}{
		{"api.UserSessionResponse", api.UserSessionResponse{ID: 1, UserAgent: header}},
		{"api.UserSessionDetailResponse", api.UserSessionDetailResponse{UserSessionResponse: api.UserSessionResponse{ID: 1, UserAgent: header}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(tc.value)
			assert.NoError(t, err)

			var decoded map[string]interface{}
			assert.NoError(t, json.Unmarshal(raw, &decoded))

			assert.Equal(t, header, decoded["userAgent"],
				"%s must publish the raw header under the userAgent key", tc.name)
		})
	}
}

// =============================================================================
// ToUserConsentResponse
// =============================================================================

func TestToUserConsentResponse_IncludesClientDetailsWhenClientLoaded(t *testing.T) {
	grantedAt := time.Date(2024, 4, 1, 9, 0, 0, 0, time.UTC)

	consent := &record.UserConsent{
		ID:        5,
		ClientID:  11,
		UserID:    22,
		Scope:     "openid profile",
		GrantedAt: sql.NullTime{Time: grantedAt, Valid: true},
		Client: record.Client{
			ID:               11,
			ClientIdentifier: "web-app",
			Description:      "The web app",
		},
	}

	resp := ToUserConsentResponse(consent)

	assert.Equal(t, int64(5), resp.ID)
	assert.Equal(t, int64(11), resp.ClientID)
	assert.Equal(t, int64(22), resp.UserID)
	assert.Equal(t, "openid profile", resp.Scope)
	assert.Equal(t, &grantedAt, resp.GrantedAt)
	assert.Equal(t, "web-app", resp.ClientIdentifier)
	assert.Equal(t, "web-app", resp.ClientName)
	assert.False(t, resp.ClientNameUnverified)
	assert.Equal(t, "The web app", resp.ClientDescription)
}

// The name is the one the consent screen showed: a self-registered client nobody has named is
// named by its own claim, marked as one.
func TestToUserConsentResponse_NamesTheClientAsTheConsentScreenDid(t *testing.T) {
	resp := ToUserConsentResponse(&record.UserConsent{ID: 5, ClientID: 11, Client: record.Client{
		ID: 11, ClientIdentifier: "dcr_a3f9", Description: "Payroll Portal", CreatedViaDCR: true}})

	assert.Equal(t, "Payroll Portal", resp.ClientName)
	assert.True(t, resp.ClientNameUnverified)
}

// The admin endpoint carries the stored description; the account endpoint, which answers the
// user, only what the consent screen shows, so a description an administrator kept off the
// sign-in screens does not reach the user through it.
func TestToAccountConsentResponses_DescriptionAsTheConsentScreenShowsIt(t *testing.T) {
	consents := []record.UserConsent{
		{ID: 1, ClientID: 11, Client: record.Client{ID: 11, ClientIdentifier: "portal", Description: "Orders and invoices", ShowDescription: true}},
		{ID: 2, ClientID: 12, Client: record.Client{ID: 12, ClientIdentifier: "legacy", Description: "Team notes: retire in Q3"}},
		{ID: 3, ClientID: 13, Client: record.Client{ID: 13, ClientIdentifier: "dcr_a3f9", Description: "Payroll Portal",
			CreatedViaDCR: true, ShowDescription: true}},
	}

	admin := ToUserConsentResponses(consents)
	account := ToAccountConsentResponses(consents)

	require.Len(t, account, 3)
	assert.Equal(t, []string{"Orders and invoices", "Team notes: retire in Q3", "Payroll Portal"},
		[]string{admin[0].ClientDescription, admin[1].ClientDescription, admin[2].ClientDescription})
	assert.Equal(t, []string{"Orders and invoices", "", ""},
		[]string{account[0].ClientDescription, account[1].ClientDescription, account[2].ClientDescription})
	assert.Equal(t, "Payroll Portal", account[2].ClientName)
	assert.Nil(t, ToAccountConsentResponses(nil))
}

// Client details are only copied when the association was actually loaded,
// which the mapper detects via a non-zero Client.ID.
func TestToUserConsentResponse_OmitsClientDetailsWhenClientNotLoaded(t *testing.T) {
	resp := ToUserConsentResponse(&record.UserConsent{
		ID:       5,
		ClientID: 11,
		Scope:    "openid",
		Client: record.Client{
			ID:               0, // not loaded
			ClientIdentifier: "stale-client",
			Description:      "stale description",
		},
	})

	assert.Empty(t, resp.ClientIdentifier)
	assert.Empty(t, resp.ClientName)
	assert.Empty(t, resp.ClientDescription)
}

func TestToUserConsentResponses_MapsEachConsentDistinctly(t *testing.T) {
	responses := ToUserConsentResponses([]record.UserConsent{
		{ID: 1, Scope: "openid"},
		{ID: 2, Scope: "profile"},
	})

	assert.Len(t, responses, 2)
	assert.Equal(t, "openid", responses[0].Scope)
	assert.Equal(t, "profile", responses[1].Scope)
}

// =============================================================================
// Groups, permissions, resources, attributes
// =============================================================================

func TestToGroupResponse_MapsFieldsAndMemberCount(t *testing.T) {
	group := &record.Group{
		ID:                   4,
		GroupIdentifier:      "admins",
		Description:          "Administrators",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
	}

	resp := ToGroupResponse(group, 17, 4)

	assert.Equal(t, int64(4), resp.ID)
	assert.Equal(t, "admins", resp.GroupIdentifier)
	assert.Equal(t, "Administrators", resp.Description)
	assert.True(t, resp.IncludeInIDToken)
	assert.False(t, resp.IncludeInAccessToken)
	assert.Equal(t, 17, resp.MemberCount, "member count comes from the argument, not the model")
	assert.Equal(t, 4, resp.ClientMemberCount, "client member count comes from the argument, not the model")
}

func TestToGroupResponses_AppliesMemberCountsPerGroup(t *testing.T) {
	groups := []record.Group{
		{ID: 1, GroupIdentifier: "a"},
		{ID: 2, GroupIdentifier: "b"},
		{ID: 3, GroupIdentifier: "c"},
	}
	memberCounts := map[int64]int{1: 10, 3: 30}
	clientCounts := map[int64]int{1: 2, 2: 5}

	responses := ToGroupResponses(groups, memberCounts, clientCounts)

	assert.Len(t, responses, 3)
	assert.Equal(t, 10, responses[0].MemberCount)
	assert.Equal(t, 2, responses[0].ClientMemberCount)
	assert.Equal(t, 0, responses[1].MemberCount, "a group missing from the map gets zero")
	assert.Equal(t, 5, responses[1].ClientMemberCount)
	assert.Equal(t, 30, responses[2].MemberCount)
	assert.Equal(t, 0, responses[2].ClientMemberCount, "a group missing from the client map gets zero")
	assert.Equal(t, "a", responses[0].GroupIdentifier)
	assert.Equal(t, "c", responses[2].GroupIdentifier)
}

func TestToGroupResponses_NilMemberCountsYieldsZeroes(t *testing.T) {
	responses := ToGroupResponses([]record.Group{{ID: 1, GroupIdentifier: "a"}}, nil, nil)

	assert.Len(t, responses, 1)
	assert.Equal(t, 0, responses[0].MemberCount)
	assert.Equal(t, 0, responses[0].ClientMemberCount)
}

func TestToGroupResponses_EmptySliceYieldsEmptySlice(t *testing.T) {
	assert.Equal(t, []api.GroupResponse{}, ToGroupResponses([]record.Group{}, nil, nil))
}

// A group that has never been updated: the NULL reaches the wire as an absent updatedAt rather
// than as a zero time, which is the difference between the console printing nothing and printing
// "01 Jan 0001" (#350).
func TestToGroupResponse_LeavesAnAbsentUpdatedAtNil(t *testing.T) {
	createdAt := time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)

	original := &record.Group{
		ID:                   4,
		GroupIdentifier:      "admins",
		Description:          "Administrators",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		CreatedAt:            sql.NullTime{Time: createdAt, Valid: true},
	}

	resp := ToGroupResponse(original, 5, 2)

	assert.Equal(t, int64(4), resp.ID)
	assert.Equal(t, "admins", resp.GroupIdentifier)
	assert.Equal(t, "Administrators", resp.Description)
	assert.True(t, resp.IncludeInIDToken)
	assert.True(t, resp.IncludeInAccessToken)
	assert.Equal(t, 5, resp.MemberCount)
	assert.Equal(t, 2, resp.ClientMemberCount)
	assert.Equal(t, &createdAt, resp.CreatedAt)
	assert.Nil(t, resp.UpdatedAt)
}

func TestToPermissionResponse_IncludesNestedResource(t *testing.T) {
	perm := &record.Permission{
		ID:                   8,
		PermissionIdentifier: "read",
		Description:          "Read access",
		ResourceID:           10,
		Resource: record.Resource{
			ID:                 10,
			ResourceIdentifier: "backend-svc",
			Description:        "Backend service",
		},
	}

	resp := ToPermissionResponse(perm)

	assert.Equal(t, int64(8), resp.ID)
	assert.Equal(t, "read", resp.PermissionIdentifier)
	assert.Equal(t, "Read access", resp.Description)
	assert.Equal(t, int64(10), resp.ResourceID)
	assert.Equal(t, int64(10), resp.Resource.ID)
	assert.Equal(t, "backend-svc", resp.Resource.ResourceIdentifier)
	assert.Equal(t, "Backend service", resp.Resource.Description)
}

func TestToPermissionResponses_MapsEachPermissionDistinctly(t *testing.T) {
	responses := ToPermissionResponses([]record.Permission{
		{ID: 1, PermissionIdentifier: "read"},
		{ID: 2, PermissionIdentifier: "write"},
	})

	assert.Len(t, responses, 2)
	assert.Equal(t, "read", responses[0].PermissionIdentifier)
	assert.Equal(t, "write", responses[1].PermissionIdentifier)
}

func TestToResourcePermissionResponses_AttachesRenameMetadataByPermissionID(t *testing.T) {
	renamedAt := time.Date(2026, 12, 10, 15, 30, 0, 0, time.UTC)
	responses := ToResourcePermissionResponses(
		[]record.Permission{
			{ID: 1, PermissionIdentifier: "read-users", Description: "Built-in"},
			{ID: 2, PermissionIdentifier: "read-users-custom", Description: "Custom"},
		},
		map[int64]record.PermissionRename{
			2: {
				PermissionID:            2,
				OldPermissionIdentifier: "read-users",
				NewPermissionIdentifier: "read-users-custom",
				RenamedAt:               renamedAt,
			},
		},
	)

	assert.Len(t, responses, 2)
	assert.Empty(t, responses[0].RenamedFrom)
	assert.Nil(t, responses[0].RenamedAt)
	assert.Equal(t, "read-users", responses[1].RenamedFrom)
	assert.Equal(t, &renamedAt, responses[1].RenamedAt)
}

func TestToResourceResponses_MapsEachResourceDistinctly(t *testing.T) {
	responses := ToResourceResponses([]record.Resource{
		{ID: 1, ResourceIdentifier: "svc-a"},
		{ID: 2, ResourceIdentifier: "svc-b"},
	})

	assert.Len(t, responses, 2)
	assert.Equal(t, "svc-a", responses[0].ResourceIdentifier)
	assert.Equal(t, "svc-b", responses[1].ResourceIdentifier)
}

func TestToUserAttributeResponse_MapsFieldsAndTimestamps(t *testing.T) {
	createdAt := time.Date(2024, 7, 1, 0, 0, 0, 0, time.UTC)
	updatedAt := time.Date(2024, 7, 2, 0, 0, 0, 0, time.UTC)

	original := &record.UserAttribute{
		ID:                   3,
		Key:                  "department",
		Value:                "engineering",
		IncludeInIDToken:     true,
		IncludeInAccessToken: false,
		UserID:               42,
		CreatedAt:            sql.NullTime{Time: createdAt, Valid: true},
		UpdatedAt:            sql.NullTime{Time: updatedAt, Valid: true},
	}

	resp := ToUserAttributeResponse(original)
	assert.Equal(t, "department", resp.Key)
	assert.Equal(t, "engineering", resp.Value)
	assert.True(t, resp.IncludeInIDToken)
	assert.False(t, resp.IncludeInAccessToken)
	assert.Equal(t, int64(42), resp.UserID)
	assert.Equal(t, &createdAt, resp.CreatedAt)
	assert.Equal(t, &updatedAt, resp.UpdatedAt)
}

func TestToUserAttributeResponses_MapsEachAttributeDistinctly(t *testing.T) {
	responses := ToUserAttributeResponses([]record.UserAttribute{
		{ID: 1, Key: "a", Value: "1"},
		{ID: 2, Key: "b", Value: "2"},
	})

	assert.Len(t, responses, 2)
	assert.Equal(t, "a", responses[0].Key)
	assert.Equal(t, "b", responses[1].Key)
}

func TestToGroupAttributeResponse_MapsFieldsAndTimestamps(t *testing.T) {
	createdAt := time.Date(2024, 8, 1, 0, 0, 0, 0, time.UTC)

	original := &record.GroupAttribute{
		ID:                   3,
		Key:                  "tier",
		Value:                "gold",
		IncludeInIDToken:     true,
		IncludeInAccessToken: true,
		GroupID:              9,
		CreatedAt:            sql.NullTime{Time: createdAt, Valid: true},
	}

	resp := ToGroupAttributeResponse(original)
	assert.Equal(t, "tier", resp.Key)
	assert.Equal(t, "gold", resp.Value)
	assert.Equal(t, int64(9), resp.GroupID)
	assert.Equal(t, &createdAt, resp.CreatedAt)
	assert.Equal(t, int64(3), resp.ID)
	assert.True(t, resp.IncludeInIDToken)
	assert.True(t, resp.IncludeInAccessToken)
	assert.Nil(t, resp.UpdatedAt)
}

func TestToGroupAttributeResponses_MapsEachAttributeDistinctly(t *testing.T) {
	responses := ToGroupAttributeResponses([]record.GroupAttribute{
		{ID: 1, Key: "a"},
		{ID: 2, Key: "b"},
	})

	assert.Len(t, responses, 2)
	assert.Equal(t, "a", responses[0].Key)
	assert.Equal(t, "b", responses[1].Key)
}

// =============================================================================
// ToClientResponse field mapping
// =============================================================================

func TestToClientResponse_MapsFields(t *testing.T) {
	pkceRequired := true
	implicitEnabled := false

	client := &record.Client{
		ID:                                      12,
		ClientIdentifier:                        "web-app",
		Description:                             "The web app",
		WebsiteURL:                              "https://app.example.com",
		PrivacyPolicyURL:                        "https://app.example.com/privacy",
		TermsOfServiceURL:                       "https://app.example.com/terms",
		DisplayName:                             "Web App",
		Enabled:                                 true,
		ConsentRequired:                         true,
		CreatedViaDCR:                           true,
		ShowLogo:                                true,
		IsPublic:                                false,
		AuthorizationCodeEnabled:                true,
		ClientCredentialsEnabled:                true,
		PKCERequired:                            &pkceRequired,
		ImplicitGrantEnabled:                    &implicitEnabled,
		ResourceOwnerPasswordCredentialsEnabled: nil,
		TokenExpirationInSeconds:                300,
		RefreshTokenOfflineIdleTimeoutInSeconds: 3600,
		RefreshTokenOfflineMaxLifetimeInSeconds: 86400,
		AllowRememberedBrowser:                  true,
		RedirectURIs:                            []record.RedirectURI{{ID: 1, URI: "https://app.example.com/cb"}},
		WebOrigins:                              []record.WebOrigin{{ID: 1, Origin: "https://app.example.com"}},
	}

	resp := ToClientResponse(context.Background(), client)

	assert.Equal(t, int64(12), resp.ID)
	assert.Equal(t, "web-app", resp.ClientIdentifier)
	assert.Equal(t, "The web app", resp.Description)
	assert.Equal(t, "https://app.example.com", resp.WebsiteURL)
	assert.Equal(t, "https://app.example.com/privacy", resp.PrivacyPolicyURL)
	assert.Equal(t, "https://app.example.com/terms", resp.TermsOfServiceURL)
	assert.Equal(t, "Web App", resp.DisplayName)
	assert.True(t, resp.Enabled)
	assert.True(t, resp.ConsentRequired)
	assert.True(t, resp.CreatedViaDCR)
	assert.True(t, resp.ShowLogo)
	assert.False(t, resp.IsPublic)
	assert.True(t, resp.AuthorizationCodeEnabled)
	assert.True(t, resp.ClientCredentialsEnabled)
	assert.Equal(t, &pkceRequired, resp.PKCERequired)
	assert.Equal(t, &implicitEnabled, resp.ImplicitGrantEnabled)
	assert.Nil(t, resp.ResourceOwnerPasswordCredentialsEnabled,
		"nil must survive the mapping so the global setting still applies")
	assert.Equal(t, 300, resp.TokenExpirationInSeconds)
	assert.Equal(t, 3600, resp.RefreshTokenOfflineIdleTimeoutInSeconds)
	assert.Equal(t, 86400, resp.RefreshTokenOfflineMaxLifetimeInSeconds)
	assert.Equal(t, []api.RedirectURIResponse{{ID: 1, URI: "https://app.example.com/cb", Problems: []api.URIProblemResponse{}}}, resp.RedirectURIs)
	assert.Equal(t, []api.WebOriginResponse{{ID: 1, Origin: "https://app.example.com"}}, resp.WebOrigins)
	assert.True(t, resp.AllowRememberedBrowser)
	assert.False(t, resp.IsSystemLevelClient)
}

// TestToClientResponse_CreatedViaDCRIsCopiedNotAssumed pins the other half of the mapping. The
// fixture above is self-registered, so a mapper that hardcoded true would satisfy it; an
// administrator-created client is what says the value is read off the client. The admin console
// badges self-registered clients straight off this field, so a mapper stuck on either value would
// mark every client or none of them (#108).
func TestToClientResponse_CreatedViaDCRIsCopiedNotAssumed(t *testing.T) {
	resp := ToClientResponse(context.Background(), &record.Client{ClientIdentifier: "web-app", CreatedViaDCR: false})
	assert.False(t, resp.CreatedViaDCR)
}

// TestToClientResponse_ReportsNoProblemForALinkThatIsNotSet: most clients set none of the three, and
// an empty link is not one to fix. The lists are empty rather than null, which a caller can walk.
func TestToClientResponse_ReportsNoProblemForALinkThatIsNotSet(t *testing.T) {
	resp := ToClientResponse(context.Background(), &record.Client{ClientIdentifier: "web-app"})
	assert.Equal(t, []api.URIProblemResponse{}, resp.WebsiteURLProblems)
	assert.Equal(t, []api.URIProblemResponse{}, resp.PrivacyPolicyURLProblems)
	assert.Equal(t, []api.URIProblemResponse{}, resp.TermsOfServiceURLProblems)
}

// TestToClientResponse_TokenEndpointAuthMethodIsTheStoredOne pins the read-only method to the
// client's stored one: a self-registered confidential client's registered method, each of the two,
// and the empty string for a client not held to one method, so the console shows the method the
// auth server enforces and nothing for any other client (#708 decision 5).
func TestToClientResponse_TokenEndpointAuthMethodIsTheStoredOne(t *testing.T) {
	for _, stored := range []string{"client_secret_basic", "client_secret_post", ""} {
		t.Run("stored "+stored, func(t *testing.T) {
			resp := ToClientResponse(context.Background(), &record.Client{ClientIdentifier: "dcr_a3f9", CreatedViaDCR: true,
				TokenEndpointAuthMethod: stored})
			assert.Equal(t, stored, resp.TokenEndpointAuthMethod)
		})
	}
}

// TestToClientResponse_AdministrativeScopesAllowedIsWhatTheServerApplies pins the allowance the
// client response carries to the rule the authorization and token endpoints apply: the admin
// console's client, whatever its row holds, or the stored yes. So what the API answers and the
// console shows agree with what the server does, even for a hand-edited row (#499 decision 5).
func TestToClientResponse_AdministrativeScopesAllowedIsWhatTheServerApplies(t *testing.T) {
	for _, c := range []struct {
		name       string
		identifier string
		stored     bool
		want       bool
	}{
		{"an ordinary client stored allowed", "web-app", true, true},
		{"an ordinary client stored not allowed", "web-app", false, false},
		{"the admin console's client stored allowed", "admin-console-client", true, true},
		{"the admin console's client with its row edited to not allowed", "admin-console-client", false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			resp := ToClientResponse(context.Background(), &record.Client{ClientIdentifier: c.identifier, AdministrativeScopesAllowed: c.stored})
			assert.Equal(t, c.want, resp.AdministrativeScopesAllowed)
		})
	}
}

// TestToClientResponse_RememberConsentIsTheStoredValue pins rememberConsent to the stored value,
// both ways and for either mode (#711 decision 6). Every writer keeps a confidential client's row on,
// so the stored value is what the server applies.
func TestToClientResponse_RememberConsentIsTheStoredValue(t *testing.T) {
	for _, isPublic := range []bool{true, false} {
		for _, stored := range []bool{true, false} {
			resp := ToClientResponse(context.Background(), &record.Client{ClientIdentifier: "web-app", IsPublic: isPublic, RememberConsent: stored})
			assert.Equalf(t, stored, resp.RememberConsent, "public %v, stored %v", isPublic, stored)
		}
	}
}

// TestToClientResponse_AllowRememberedBrowserIsTheStoredValue pins allowRememberedBrowser to the
// stored value for both true and false, including for the admin console's client (#1168 decision 4).
func TestToClientResponse_AllowRememberedBrowserIsTheStoredValue(t *testing.T) {
	for _, identifier := range []string{"web-app", "admin-console-client"} {
		for _, stored := range []bool{true, false} {
			resp := ToClientResponse(context.Background(), &record.Client{ClientIdentifier: identifier, AllowRememberedBrowser: stored})
			assert.Equalf(t, stored, resp.AllowRememberedBrowser, "identifier %s, stored %v", identifier, stored)
		}
	}
}

// TestToClientGlobalSettingsResponse_MapsRememberBrowserEnabled pins the global remembered-browser
// switch and policy blocker (deployment sign-in methods and built-in console entry verification) on
// ClientGlobalSettingsResponse alongside the inherited defaults (#1168 decision 4, #1110 decision 10).
func TestToClientGlobalSettingsResponse_MapsRememberBrowserEnabled(t *testing.T) {
	consoleClient := &record.Client{ID: 1, ClientIdentifier: builtin.AdminConsoleClientIdentifier, Enabled: true}
	otherClient := &record.Client{ID: 7, ClientIdentifier: "portal", Enabled: true, AdministrativeScopesAllowed: true}

	assert.Equal(t, api.ClientGlobalSettingsResponse{}, ToClientGlobalSettingsResponse(nil, nil))
	assert.Equal(t, api.ClientGlobalSettingsResponse{}, ToClientGlobalSettingsResponse(nil, consoleClient))
	for _, enabled := range []bool{true, false} {
		got := ToClientGlobalSettingsResponse(&record.Settings{
			PKCERequired:           true,
			RememberBrowserEnabled: enabled,
			SignInMethodsLevel1:    `["pwd"]`,
			SignInMethodsLevel2:    `["otp"]`,
		}, otherClient)
		assert.True(t, got.PKCERequired)
		assert.Equal(t, enabled, got.RememberBrowserEnabled)
		assert.False(t, got.RememberBrowserBlockedByPolicy)
		assert.Equal(t, []api.ClientSignInMethod{
			{ID: "pwd", Required: true},
			{ID: "otp", Required: true},
		}, got.SignInMethods, "default policy omits fallback recovery_code and marks sole primary methods required")
	}

	for _, tc := range []struct {
		name string
		l1   string
		l2   string
	}{
		{name: "level 1 empty", l1: `[]`, l2: `["otp"]`},
		{name: "level 2 empty", l1: `["pwd"]`, l2: `[]`},
		{name: "malformed level 1", l1: `{bad`, l2: `["otp"]`},
		{name: "unset methods", l1: "", l2: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ToClientGlobalSettingsResponse(&record.Settings{
				RememberBrowserEnabled: true,
				SignInMethodsLevel1:    tc.l1,
				SignInMethodsLevel2:    tc.l2,
			}, otherClient)
			assert.True(t, got.RememberBrowserEnabled, "global switch stays separate from policy blocker")
			assert.True(t, got.RememberBrowserBlockedByPolicy)
		})
	}

	t.Run("admin verification at entry blocks only the built-in console client", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			client        *record.Client
			mode          string
			globalEnabled bool
			wantBlocked   bool
		}{
			{
				name:          "built-in console blocked under verify-at-entry",
				client:        consoleClient,
				mode:          record.AdminVerifyAtEntry,
				globalEnabled: true,
				wantBlocked:   true,
			},
			{
				name:          "built-in console blocked under verify-at-entry even when global switch is off",
				client:        consoleClient,
				mode:          record.AdminVerifyAtEntry,
				globalEnabled: false,
				wantBlocked:   true,
			},
			{
				name:          "built-in console not blocked under selective verification",
				client:        consoleClient,
				mode:          record.AdminSelective,
				globalEnabled: true,
				wantBlocked:   false,
			},
			{
				name:          "built-in console not blocked under trust",
				client:        consoleClient,
				mode:          record.AdminTrust,
				globalEnabled: true,
				wantBlocked:   false,
			},
			{
				name:          "built-in console not blocked when verification mode is empty",
				client:        consoleClient,
				mode:          "",
				globalEnabled: true,
				wantBlocked:   false,
			},
			{
				name:          "different client not blocked under verify-at-entry",
				client:        otherClient,
				mode:          record.AdminVerifyAtEntry,
				globalEnabled: true,
				wantBlocked:   false,
			},
			{
				name:          "nil client not blocked under verify-at-entry",
				client:        nil,
				mode:          record.AdminVerifyAtEntry,
				globalEnabled: true,
				wantBlocked:   false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := ToClientGlobalSettingsResponse(&record.Settings{
					RememberBrowserEnabled: tc.globalEnabled,
					AdminVerification:      tc.mode,
					SignInMethodsLevel1:    `["pwd"]`,
					SignInMethodsLevel2:    `["otp"]`,
				}, tc.client)
				assert.Equal(t, tc.globalEnabled, got.RememberBrowserEnabled)
				assert.Equal(t, tc.wantBlocked, got.RememberBrowserBlockedByPolicy)
			})
		}
	})

	t.Run("synthetic registry deployment methods and SMTP prerequisite", func(t *testing.T) {
		pwd, ok := signinmethods.Default().Method(signinmethods.IDPassword)
		require.True(t, ok)
		otp, ok := signinmethods.Default().Method(signinmethods.IDOTP)
		require.True(t, ok)
		recoveryCode, ok := signinmethods.Default().Method(signinmethods.IDRecoveryCode)
		require.True(t, ok)
		otpWithSMTP := otp
		otpWithSMTP.Flow.Needs.EmailDelivery = true

		passkey := signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: "passkey", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil },
				Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
			},
		}
		webauthn := signinmethods.Method{
			Protocol: signinmethods.Protocol{ID: "webauthn", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"hwk"}},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil },
				Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
			},
		}
		reg, err := signinmethods.NewRegistryWithDefaults(
			signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{signinmethods.IDOTP}},
			pwd, otp, recoveryCode, passkey, webauthn,
		)
		require.NoError(t, err)
		smtpReg, err := signinmethods.NewRegistryWithDefaults(
			signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{signinmethods.IDOTP}},
			pwd, otpWithSMTP, recoveryCode, passkey, webauthn,
		)
		require.NoError(t, err)

		for _, tc := range []struct {
			name        string
			registry    *signinmethods.Registry
			client      *record.Client
			settings    *record.Settings
			wantBlocked bool
			wantMethods []api.ClientSignInMethod
		}{
			{
				name:        "both pwd and otp accepted alongside alternatives",
				registry:    reg,
				client:      otherClient,
				settings:    &record.Settings{RememberBrowserEnabled: true, SignInMethodsLevel1: `["passkey","pwd"]`, SignInMethodsLevel2: `["webauthn","otp"]`},
				wantBlocked: false,
				wantMethods: []api.ClientSignInMethod{
					{ID: "pwd", Required: false},
					{ID: "otp", Required: false},
					{ID: "passkey", Required: false},
					{ID: "webauthn", Required: false},
				},
			},
			{
				name:        "both pwd and otp accepted but console blocked by entry verification",
				registry:    reg,
				client:      consoleClient,
				settings:    &record.Settings{RememberBrowserEnabled: true, AdminVerification: record.AdminVerifyAtEntry, SignInMethodsLevel1: `["passkey","pwd"]`, SignInMethodsLevel2: `["webauthn","otp"]`},
				wantBlocked: true,
				wantMethods: []api.ClientSignInMethod{
					{ID: "pwd", Required: false},
					{ID: "otp", Required: false},
					{ID: "passkey", Required: false},
					{ID: "webauthn", Required: false},
				},
			},
			{
				name:        "level 1 replaced with passkey only",
				registry:    reg,
				client:      otherClient,
				settings:    &record.Settings{RememberBrowserEnabled: true, SignInMethodsLevel1: `["passkey"]`, SignInMethodsLevel2: `["otp"]`},
				wantBlocked: true,
				wantMethods: []api.ClientSignInMethod{
					{ID: "pwd", Required: false},
					{ID: "otp", Required: true},
					{ID: "passkey", Required: true},
					{ID: "webauthn", Required: false},
				},
			},
			{
				name:        "level 2 replaced with webauthn only",
				registry:    reg,
				client:      otherClient,
				settings:    &record.Settings{RememberBrowserEnabled: true, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["webauthn"]`},
				wantBlocked: true,
				wantMethods: []api.ClientSignInMethod{
					{ID: "pwd", Required: true},
					{ID: "otp", Required: false},
					{ID: "passkey", Required: false},
					{ID: "webauthn", Required: true},
				},
			},
			{
				name:        "otp configured but unavailable when SMTP off",
				registry:    smtpReg,
				client:      otherClient,
				settings:    &record.Settings{RememberBrowserEnabled: true, SMTPEnabled: false, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp","webauthn"]`},
				wantBlocked: true,
				wantMethods: []api.ClientSignInMethod{
					{ID: "pwd", Required: true},
					{ID: "otp", Required: false},
					{ID: "passkey", Required: false},
					{ID: "webauthn", Required: true},
				},
			},
			{
				name:        "otp available when SMTP on",
				registry:    smtpReg,
				client:      otherClient,
				settings:    &record.Settings{RememberBrowserEnabled: true, SMTPEnabled: true, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp","webauthn"]`},
				wantBlocked: false,
				wantMethods: []api.ClientSignInMethod{
					{ID: "pwd", Required: true},
					{ID: "otp", Required: false},
					{ID: "passkey", Required: false},
					{ID: "webauthn", Required: false},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := ToClientGlobalSettingsResponseWithRegistry(tc.settings, tc.client, tc.registry)
				assert.True(t, got.RememberBrowserEnabled)
				assert.Equal(t, tc.wantBlocked, got.RememberBrowserBlockedByPolicy)
				assert.Equal(t, tc.wantMethods, got.SignInMethods)
			})
		}
	})
}

// =============================================================================
// Audit timestamps
//
// Every mapper copies createdAt / updatedAt out of a sql.NullTime, and each one
// does it with its own pair of branches. These are the timestamps an admin sees
// in the console, so both the present and absent cases are worth pinning across
// the mappers rather than only on api.UserResponse.
// =============================================================================

func TestMappers_CopyCreatedAtAndUpdatedAt(t *testing.T) {
	createdAt := time.Date(2024, 9, 1, 8, 0, 0, 0, time.UTC)
	updatedAt := time.Date(2024, 9, 2, 9, 30, 0, 0, time.UTC)
	valid := sql.NullTime{Time: createdAt, Valid: true}
	validUpdated := sql.NullTime{Time: updatedAt, Valid: true}

	t.Run("user session", func(t *testing.T) {
		resp := ToUserSessionResponse(&record.UserSession{
			ID: 1, CreatedAt: valid, UpdatedAt: validUpdated,
		})
		assert.Equal(t, &createdAt, resp.CreatedAt)
		assert.Equal(t, &updatedAt, resp.UpdatedAt)
	})

	t.Run("user consent", func(t *testing.T) {
		resp := ToUserConsentResponse(&record.UserConsent{
			ID: 1, CreatedAt: valid, UpdatedAt: validUpdated,
		})
		assert.Equal(t, &createdAt, resp.CreatedAt)
		assert.Equal(t, &updatedAt, resp.UpdatedAt)
		assert.Nil(t, resp.GrantedAt, "an ungranted consent has no grantedAt")
	})

	t.Run("group", func(t *testing.T) {
		resp := ToGroupResponse(&record.Group{ID: 1, CreatedAt: valid, UpdatedAt: validUpdated}, 0, 0)
		assert.Equal(t, &createdAt, resp.CreatedAt)
		assert.Equal(t, &updatedAt, resp.UpdatedAt)
	})

	t.Run("group attribute", func(t *testing.T) {
		resp := ToGroupAttributeResponse(&record.GroupAttribute{
			ID: 1, CreatedAt: valid, UpdatedAt: validUpdated,
		})
		assert.Equal(t, &createdAt, resp.CreatedAt)
		assert.Equal(t, &updatedAt, resp.UpdatedAt)
	})

	t.Run("user attribute", func(t *testing.T) {
		resp := ToUserAttributeResponse(&record.UserAttribute{
			ID: 1, CreatedAt: valid, UpdatedAt: validUpdated,
		})
		assert.Equal(t, &createdAt, resp.CreatedAt)
		assert.Equal(t, &updatedAt, resp.UpdatedAt)
	})

	t.Run("user", func(t *testing.T) {
		resp := ToUserResponse(&record.User{ID: 1, CreatedAt: valid, UpdatedAt: validUpdated})
		assert.Equal(t, &createdAt, resp.CreatedAt)
		assert.Equal(t, &updatedAt, resp.UpdatedAt)
		assert.Nil(t, resp.BirthDate, "an absent birth date reaches the wire as null")
	})

	t.Run("client", func(t *testing.T) {
		resp := ToClientResponse(context.Background(), &record.Client{ID: 1, CreatedAt: valid, UpdatedAt: validUpdated})
		assert.Equal(t, &createdAt, resp.CreatedAt)
		assert.Equal(t, &updatedAt, resp.UpdatedAt)
	})
}

func TestToClientResponses_MapsEachClientDistinctly(t *testing.T) {
	responses := ToClientResponses(context.Background(), []record.Client{
		{ID: 1, ClientIdentifier: "one"},
		{ID: 2, ClientIdentifier: "two"},
	})

	assert.Len(t, responses, 2)
	assert.Equal(t, "one", responses[0].ClientIdentifier)
	assert.Equal(t, "two", responses[1].ClientIdentifier)
}

func TestToClientResponses_EmptySliceYieldsEmptySlice(t *testing.T) {
	assert.Equal(t, []api.ClientResponse{}, ToClientResponses(context.Background(), []record.Client{}))
}

func TestToRoleResponse_MapsDisclosureSettingsAndClientIDs(t *testing.T) {
	assert.Nil(t, ToRoleResponse(nil, record.RoleHolderCounts{}, nil))

	t.Run("restricted role deduplicates and sorts clientIds", func(t *testing.T) {
		role := &record.Role{
			ID:                   9,
			RoleIdentifier:       "payroll-approver",
			Description:          "Approves payroll",
			IncludeInIDToken:     true,
			IncludeInAccessToken: false,
			VisibleToAllClients:  false,
		}
		input := []int64{30, 10, 30, 20}
		resp := ToRoleResponse(role, record.RoleHolderCounts{UserCount: 2, GroupCount: 1, ClientCount: 3}, input)
		require.NotNil(t, resp)
		assert.True(t, resp.IncludeInIDToken)
		assert.False(t, resp.IncludeInAccessToken)
		assert.False(t, resp.VisibleToAllClients)
		assert.Equal(t, []int64{10, 20, 30}, resp.ClientIDs)
		assert.Equal(t, []int64{30, 10, 30, 20}, input, "must not mutate caller slice")
	})

	t.Run("all-clients role always returns empty non-nil clientIds", func(t *testing.T) {
		role := &record.Role{
			ID:                  10,
			RoleIdentifier:      "blog-editor",
			VisibleToAllClients: true,
		}
		resp := ToRoleResponse(role, record.RoleHolderCounts{}, []int64{99})
		require.NotNil(t, resp)
		assert.NotNil(t, resp.ClientIDs)
		assert.Empty(t, resp.ClientIDs)
	})

	t.Run("restricted role with no clients returns empty non-nil clientIds", func(t *testing.T) {
		role := &record.Role{
			ID:                  11,
			RoleIdentifier:      "hidden-role",
			VisibleToAllClients: false,
		}
		resp := ToRoleResponse(role, record.RoleHolderCounts{}, nil)
		require.NotNil(t, resp)
		assert.NotNil(t, resp.ClientIDs)
		assert.Empty(t, resp.ClientIDs)
	})
}

func TestToRoleVisibleClientResponses_SortsByIdentifier(t *testing.T) {
	empty := ToRoleVisibleClientResponses(nil)
	assert.NotNil(t, empty)
	assert.Empty(t, empty)

	got := ToRoleVisibleClientResponses([]record.Client{
		{ID: 30, ClientIdentifier: "payroll-web", Description: "Not emitted"},
		{ID: 10, ClientIdentifier: "alpha-app", Description: "Not emitted"},
		{ID: 20, ClientIdentifier: "blog-web"},
	})
	assert.Equal(t, []api.RoleVisibleClientResponse{
		{ID: 10, ClientIdentifier: "alpha-app"},
		{ID: 20, ClientIdentifier: "blog-web"},
		{ID: 30, ClientIdentifier: "payroll-web"},
	}, got)
}

func TestToSettingsNewUserDefaultsResponse_SortsByIdentifierAndReturnsEmptyArrays(t *testing.T) {
	empty := ToSettingsNewUserDefaultsResponse(record.NewUserDefaults{})
	assert.NotNil(t, empty.Roles)
	assert.NotNil(t, empty.Groups)
	assert.Empty(t, empty.Roles)
	assert.Empty(t, empty.Groups)

	got := ToSettingsNewUserDefaultsResponse(record.NewUserDefaults{
		Roles: []record.NewUserDefaultRoleItem{
			{ID: 20, RoleIdentifier: "member"},
			{ID: 10, RoleIdentifier: "customer"},
		},
		Groups: []record.NewUserDefaultGroupItem{
			{ID: 40, GroupIdentifier: "users"},
			{ID: 30, GroupIdentifier: "everyone"},
		},
	})
	assert.Equal(t, api.SettingsNewUserDefaultsResponse{
		Roles: []api.NewUserDefaultRoleResponse{
			{ID: 10, RoleIdentifier: "customer"},
			{ID: 20, RoleIdentifier: "member"},
		},
		Groups: []api.NewUserDefaultGroupResponse{
			{ID: 30, GroupIdentifier: "everyone"},
			{ID: 40, GroupIdentifier: "users"},
		},
	}, got)
}

func TestToSettingsSignInMethodsResponse_DefaultDiagnosticsAndSyntheticRegistry(t *testing.T) {

	t.Run("default shipped settings return ordered methods, password hint, empty warnings and diagnostics", func(t *testing.T) {
		got := ToSettingsSignInMethodsResponse(&record.Settings{
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		})
		assert.Equal(t, api.SettingsSignInMethodsResponse{
			Level1: []string{"pwd"},
			Level2: []string{"otp"},
			Methods: []api.SignInMethodResponse{
				{
					ID:                 "pwd",
					Kinds:              []string{"knowledge"},
					AllowedLevels:      []int{1},
					RequiresEnrollment: true,
					FallbackOf:         nil,
					Needs:              []string{},
					MissingNeeds:       []string{},
					Available:          true,
				},
				{
					ID:                 "otp",
					Kinds:              []string{"possession"},
					AllowedLevels:      []int{2},
					RequiresEnrollment: true,
					FallbackOf:         nil,
					Needs:              []string{},
					MissingNeeds:       []string{},
					Available:          true,
				},
				{
					ID:                 "recovery_code",
					Kinds:              []string{"possession"},
					AllowedLevels:      []int{2},
					RequiresEnrollment: true,
					Fallback:           true,
					Needs:              []string{},
					MissingNeeds:       []string{},
					Available:          true,
				},
			},
			Hints: []api.SignInMethodAdviceResponse{
				{Code: "restricted_level1", Level: 1, Kinds: []string{}},
			},
			Warnings:    []api.SignInMethodAdviceResponse{},
			Diagnostics: []api.SignInMethodDiagnosticResponse{},
		}, got)
	})

	t.Run("invalid stored policy reports empty arrays and diagnostics without nil slices", func(t *testing.T) {
		got := ToSettingsSignInMethodsResponse(&record.Settings{
			SignInMethodsLevel1: `not-json`,
			SignInMethodsLevel2: `[]`,
		})
		assert.NotNil(t, got.Level1)
		assert.NotNil(t, got.Level2)
		assert.NotNil(t, got.Hints)
		assert.NotNil(t, got.Warnings)
		assert.Empty(t, got.Level1)
		assert.Empty(t, got.Level2)
		assert.Empty(t, got.Hints)
		assert.Empty(t, got.Warnings)
		assert.Equal(t, []api.SignInMethodDiagnosticResponse{
			{Code: "invalid_stored_methods", Level: 1},
			{Code: "no_usable_method", Level: 1},
			{Code: "no_usable_method", Level: 2},
		}, got.Diagnostics)
	})

	t.Run("configured unavailable method stays visible while advice evaluates usable choices", func(t *testing.T) {
		reg, err := signinmethods.NewRegistryWithDefaults(
			signinmethods.LevelPolicy{Level1: []string{"pwd"}, Level2: []string{"otp"}},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: "pwd", FactorKinds: signinmethods.FactorKnowledge, AMRValues: []string{"pwd"}},
				Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level1, RequiresEnrollment: true, Step: signinmethods.Step{State: "l1_pwd", Path: "/auth/pwd"}},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: "email_code", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"email_code"}},
				Flow: signinmethods.Flow{
					AllowedLevels: signinmethods.Level1 | signinmethods.Level2,
					Needs:         signinmethods.Needs{EmailDelivery: true, EmailAddress: true},
					Step:          signinmethods.Step{State: "email", Path: "/auth/email"},
				},
			},
			signinmethods.Method{
				Protocol: signinmethods.Protocol{ID: "otp", FactorKinds: signinmethods.FactorPossession, AMRValues: []string{"otp"}},
				Flow:     signinmethods.Flow{AllowedLevels: signinmethods.Level2, RequiresEnrollment: true, Step: signinmethods.Step{State: "l2_otp", Path: "/auth/otp"}, SetupStep: signinmethods.Step{State: "l2_otp", Path: "/auth/otp"}},
			},
		)
		require.NoError(t, err)

		// SMTP disabled -> email_code stays configured in level1 but unavailable, so usable level1 is ["pwd"] (hint only, no shared possession warning).
		gotOff := ToSettingsSignInMethodsResponseWithRegistry(&record.Settings{
			SMTPEnabled:         false,
			SignInMethodsLevel1: `["email_code","pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}, reg)
		assert.Equal(t, []string{"email_code", "pwd"}, gotOff.Level1)
		assert.Equal(t, []string{"emailDelivery", "emailAddress"}, gotOff.Methods[1].Needs)
		assert.Equal(t, []string{"emailDelivery"}, gotOff.Methods[1].MissingNeeds)
		assert.False(t, gotOff.Methods[1].Available)
		assert.Equal(t, []api.SignInMethodAdviceResponse{{Code: "restricted_level1", Level: 1, Kinds: []string{}}}, gotOff.Hints)
		assert.Empty(t, gotOff.Warnings)

		// SMTP enabled -> email_code becomes available, producing restricted_level1 + shared_factor_kind warnings.
		gotOn := ToSettingsSignInMethodsResponseWithRegistry(&record.Settings{
			SMTPEnabled:         true,
			SignInMethodsLevel1: `["email_code","pwd"]`,
			SignInMethodsLevel2: `["otp"]`,
		}, reg)
		assert.Empty(t, gotOn.Methods[1].MissingNeeds)
		assert.True(t, gotOn.Methods[1].Available)
		assert.Empty(t, gotOn.Hints)
		assert.Equal(t, []api.SignInMethodAdviceResponse{
			{Code: "restricted_level1", Level: 1, Kinds: []string{}},
			{Code: "shared_factor_kind", Level: 2, Kinds: []string{"possession"}},
		}, gotOn.Warnings)
	})
}
