package ceremony

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two literals below are what AuthContext serialized to while this type lived in
// core/oauthprovider, captured from that tree before #339 moved it. They are the wire format of an
// in-flight ceremony: Store marshals held sign-ins to JSON and puts the string in the session, so a
// ceremony that began on an older binary is decoded by the new one, and the keys below are the
// whole of the contract between them. Each stored field on Request and AuthContext declares its key
// with a json tag, which is the Go name the field had when these were captured, so a field is
// respelled without moving its key; TestAuthContextWire_EveryFieldDeclaresItsKey holds every field
// to one (#482).
//
// Both predate RequestedScope (#436) and the move of request fields onto ceremony.Request (#1089),
// so they are the decode side only: what a ceremony in flight across an upgrade carries.
// RequestedScope decodes from them as "", and re-encoding writes the flat keys in the order
// Request's fields and AuthContext's attempt fields declare them, which the Reencoded literals pin.
const populatedAuthContextJSON = `{"ClientId":"client-one","RedirectURI":"https://rp.example/cb","ResponseType":"code","CodeChallengeMethod":"S256","CodeChallenge":"challenge","ResponseMode":"query","Scope":"openid profile","ConsentedScope":"openid","MaxAge":"300","AcrValuesFromAuthorizeRequest":"urn:goiabada:level2_optional","State":"state-value","Nonce":"nonce-value","UserAgent":"probe/1.0","IpAddress":"203.0.113.7","AcrLevel":"urn:goiabada:level1","AuthMethods":"pwd otp","UserId":42,"AuthState":"ready_to_issue_code","Prompt":"consent","AuthenticatedAt":"2026-09-15T12:34:56Z","IdTokenHintSub":"sub-value","Level1AuthCompleted":true,"AuthStateGeneration":3,"OtpConfigGeneration":7,"OTPKeyURL":"otpauth://totp/x","CeremonyId":"ceremony-1","UILocales":["pt-BR","en"],"DeferredErrorCode":"invalid_scope","DeferredErrorDescription":"bad scope","TargetAcrLevel":"urn:goiabada:level2_mandatory"}`

// No field carries omitempty, so every key is present even on a zero value. That is what makes
// the zero literal worth its place: a tag that renamed a key or added omitempty to any field shows
// up here, where the populated literal alone could miss a key whose value was empty.
const zeroAuthContextJSON = `{"ClientId":"","RedirectURI":"","ResponseType":"","CodeChallengeMethod":"","CodeChallenge":"","ResponseMode":"","Scope":"","ConsentedScope":"","MaxAge":"","AcrValuesFromAuthorizeRequest":"","State":"","Nonce":"","UserAgent":"","IpAddress":"","AcrLevel":"","AuthMethods":"","UserId":0,"AuthState":"","Prompt":"","AuthenticatedAt":null,"IdTokenHintSub":"","Level1AuthCompleted":false,"AuthStateGeneration":0,"OtpConfigGeneration":null,"OTPKeyURL":"","CeremonyId":"","UILocales":null,"DeferredErrorCode":"","DeferredErrorDescription":"","TargetAcrLevel":""}`

// The two literals above as this binary writes them back through Store's private wire form: the
// same flat keys and values, written with Request's 23 fields first and AuthContext's attempt
// fields second, including fields declared after the pre-move literals: RememberBrowserMaxDays
// (#1168), RequestedScope (#436), DPoPJkt (#42), SafeMode (#816), PasswordVerifiedAt and
// Level2EvidenceGeneration (#542), AdoptedSessionAuthTime (#538), RecoveryCodes (#257), KeepSignedIn
// (#743), and the remembered-browser password generation and single-use attempt fields (#1172).
const populatedAuthContextJSONReencoded = `{"CeremonyId":"ceremony-1","ClientId":"client-one","RedirectURI":"https://rp.example/cb","ResponseType":"code","CodeChallengeMethod":"S256","CodeChallenge":"challenge","ResponseMode":"query","MaxAge":"300","AcrValuesFromAuthorizeRequest":"urn:goiabada:level2_optional","State":"state-value","Nonce":"nonce-value","UserAgent":"probe/1.0","IpAddress":"203.0.113.7","UILocales":["pt-BR","en"],"Prompt":"consent","IdTokenHintSub":"sub-value","TargetAcrLevel":"urn:goiabada:level2_mandatory","RememberBrowserMaxDays":0,"DeferredErrorCode":"invalid_scope","DeferredErrorDescription":"bad scope","RequestedScope":"","DPoPJkt":"","SafeMode":false,"AccountReturnPath":"","RequireFreshAuth":false,"AccountFlowId":"","Scope":"openid profile","ConsentedScope":"openid","AcrLevel":"urn:goiabada:level1","AuthMethods":"pwd otp","UserId":42,"AuthState":"ready_to_issue_code","AuthenticatedAt":"2026-09-15T12:34:56Z","Level1AuthCompleted":true,"AuthStateGeneration":3,"OtpConfigGeneration":7,"OTPKeyURL":"otpauth://totp/x","PasswordVerifiedAt":null,"OtpClaimGeneration":null,"AdoptedSessionAuthTime":null,"RecoveryCodes":null,"KeepSignedIn":null,"PasswordAuthStateGeneration":null,"PasswordOtpConfigGeneration":null,"RememberBrowserRevision":"","RememberBrowserOffer":null,"RememberBrowserOptIn":null,"RememberBrowserSkip":null,"RememberBrowserSpent":false,"RememberBrowserSkipAttempted":false,"RememberBrowserBoundSkip":null,"FreshLevel1Method":"","FreshLevel2Method":""}`

const zeroAuthContextJSONReencoded = `{"CeremonyId":"","ClientId":"","RedirectURI":"","ResponseType":"","CodeChallengeMethod":"","CodeChallenge":"","ResponseMode":"","MaxAge":"","AcrValuesFromAuthorizeRequest":"","State":"","Nonce":"","UserAgent":"","IpAddress":"","UILocales":null,"Prompt":"","IdTokenHintSub":"","TargetAcrLevel":"","RememberBrowserMaxDays":0,"DeferredErrorCode":"","DeferredErrorDescription":"","RequestedScope":"","DPoPJkt":"","SafeMode":false,"AccountReturnPath":"","RequireFreshAuth":false,"AccountFlowId":"","Scope":"","ConsentedScope":"","AcrLevel":"","AuthMethods":"","UserId":0,"AuthState":"","AuthenticatedAt":null,"Level1AuthCompleted":false,"AuthStateGeneration":0,"OtpConfigGeneration":null,"OTPKeyURL":"","PasswordVerifiedAt":null,"OtpClaimGeneration":null,"AdoptedSessionAuthTime":null,"RecoveryCodes":null,"KeepSignedIn":null,"PasswordAuthStateGeneration":null,"PasswordOtpConfigGeneration":null,"RememberBrowserRevision":"","RememberBrowserOffer":null,"RememberBrowserOptIn":null,"RememberBrowserSkip":null,"RememberBrowserSpent":false,"RememberBrowserSkipAttempted":false,"RememberBrowserBoundSkip":null,"FreshLevel1Method":"","FreshLevel2Method":""}`

// A ceremony written before #1089 moved request fields onto ceremony.Request, with RequestedScope
// set (the shape minted after #436): kept as a decode input for sign-ins in flight across the
// deploy. requestedScopeAuthContextJSONReencoded is how this binary writes it back.
const requestedScopeAuthContextJSON = `{"ClientId":"client-one","RedirectURI":"https://rp.example/cb","ResponseType":"code","CodeChallengeMethod":"S256","CodeChallenge":"challenge","ResponseMode":"query","Scope":"openid profile","ConsentedScope":"openid","MaxAge":"300","AcrValuesFromAuthorizeRequest":"urn:goiabada:level2_optional","State":"state-value","Nonce":"nonce-value","UserAgent":"probe/1.0","IpAddress":"203.0.113.7","AcrLevel":"urn:goiabada:level1","AuthMethods":"pwd otp","UserId":42,"AuthState":"ready_to_issue_code","Prompt":"consent","AuthenticatedAt":"2026-09-15T12:34:56Z","IdTokenHintSub":"sub-value","Level1AuthCompleted":true,"AuthStateGeneration":3,"OtpConfigGeneration":7,"OTPKeyURL":"otpauth://totp/x","CeremonyId":"ceremony-1","UILocales":["pt-BR","en"],"DeferredErrorCode":"invalid_scope","DeferredErrorDescription":"bad scope","TargetAcrLevel":"urn:goiabada:level2_mandatory","RequestedScope":"openid profile email","PasswordVerifiedAt":null,"OtpClaimGeneration":null,"AdoptedSessionAuthTime":null,"RecoveryCodes":null,"KeepSignedIn":null,"DPoPJkt":"","SafeMode":false}`

const requestedScopeAuthContextJSONReencoded = `{"CeremonyId":"ceremony-1","ClientId":"client-one","RedirectURI":"https://rp.example/cb","ResponseType":"code","CodeChallengeMethod":"S256","CodeChallenge":"challenge","ResponseMode":"query","MaxAge":"300","AcrValuesFromAuthorizeRequest":"urn:goiabada:level2_optional","State":"state-value","Nonce":"nonce-value","UserAgent":"probe/1.0","IpAddress":"203.0.113.7","UILocales":["pt-BR","en"],"Prompt":"consent","IdTokenHintSub":"sub-value","TargetAcrLevel":"urn:goiabada:level2_mandatory","RememberBrowserMaxDays":0,"DeferredErrorCode":"invalid_scope","DeferredErrorDescription":"bad scope","RequestedScope":"openid profile email","DPoPJkt":"","SafeMode":false,"AccountReturnPath":"","RequireFreshAuth":false,"AccountFlowId":"","Scope":"openid profile","ConsentedScope":"openid","AcrLevel":"urn:goiabada:level1","AuthMethods":"pwd otp","UserId":42,"AuthState":"ready_to_issue_code","AuthenticatedAt":"2026-09-15T12:34:56Z","Level1AuthCompleted":true,"AuthStateGeneration":3,"OtpConfigGeneration":7,"OTPKeyURL":"otpauth://totp/x","PasswordVerifiedAt":null,"OtpClaimGeneration":null,"AdoptedSessionAuthTime":null,"RecoveryCodes":null,"KeepSignedIn":null,"PasswordAuthStateGeneration":null,"PasswordOtpConfigGeneration":null,"RememberBrowserRevision":"","RememberBrowserOffer":null,"RememberBrowserOptIn":null,"RememberBrowserSkip":null,"RememberBrowserSpent":false,"RememberBrowserSkipAttempted":false,"RememberBrowserBoundSkip":null,"FreshLevel1Method":"","FreshLevel2Method":""}`

// decodeWireAuthContext drives Store's own decoder (heldIn) on a single serialized sign-in object.
func decodeWireAuthContext(t *testing.T, raw string) AuthContext {
	t.Helper()
	held, err := heldIn(map[string]any{sessionkeys.AuthContexts: "[" + raw + "]"})
	require.NoError(t, err)
	require.Len(t, held, 1)
	return held[0]
}

// encodeWireAuthContext drives Store's own encoder (putHeld) on a single sign-in and returns its
// JSON object bytes.
func encodeWireAuthContext(t *testing.T, ac AuthContext) string {
	t.Helper()
	values := map[string]any{}
	require.NoError(t, putHeld(values, []AuthContext{ac}))
	raw, ok := values[sessionkeys.AuthContexts].(string)
	require.True(t, ok)
	require.Truef(t, strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]"), "expected JSON array, got %s", raw)
	return raw[1 : len(raw)-1]
}

// populatedAuthContext is the value populatedAuthContextJSON decodes to, optionally with request
// fields adjusted by adjust before the context is constructed.
func populatedAuthContext(adjust ...func(*Request)) AuthContext {
	authenticatedAt := time.Date(2026, 9, 15, 12, 34, 56, 0, time.UTC)
	otpConfigGeneration := int64(7)
	req := Request{
		ClientID:                      "client-one",
		RedirectURI:                   "https://rp.example/cb",
		ResponseType:                  "code",
		CodeChallengeMethod:           "S256",
		CodeChallenge:                 "challenge",
		ResponseMode:                  "query",
		MaxAge:                        "300",
		ACRValuesFromAuthorizeRequest: "urn:goiabada:level2_optional",
		State:                         "state-value",
		Nonce:                         "nonce-value",
		UserAgent:                     "probe/1.0",
		IPAddress:                     "203.0.113.7",
		Prompt:                        "consent",
		IDTokenHintSub:                "sub-value",
		CeremonyID:                    "ceremony-1",
		UILocales:                     []string{"pt-BR", "en"},
		DeferredErrorCode:             "invalid_scope",
		DeferredErrorDescription:      "bad scope",
		TargetACRLevel:                "urn:goiabada:level2_mandatory",
	}
	for _, fn := range adjust {
		fn(&req)
	}
	ac := NewAuthContext(req)
	ac.Scope = "openid profile"
	ac.ConsentedScope = "openid"
	ac.ACRLevel = "urn:goiabada:level1"
	ac.AuthMethods = "pwd otp"
	ac.UserID = 42
	ac.AuthState = AuthStateReadyToIssueCode
	ac.AuthenticatedAt = &authenticatedAt
	ac.Level1AuthCompleted = true
	ac.AuthStateGeneration = 3
	ac.Level2Generation = &otpConfigGeneration
	ac.OTPKeyURL = "otpauth://totp/x"
	return *ac
}

// TestAuthContextWire_PopulatedRoundTrip decodes a pre-move ceremony and re-encodes it, and both
// halves are load-bearing. encoding/json discards a key with no matching field, so decoding alone
// still passes after a field is deleted -- which is precisely the value a ceremony in flight across
// a deployment would lose. Encoding alone still passes after a field is added.
func TestAuthContextWire_PopulatedRoundTrip(t *testing.T) {
	got := decodeWireAuthContext(t, populatedAuthContextJSON)
	assert.Equal(t, populatedAuthContext(), got)

	encoded := encodeWireAuthContext(t, got)
	assert.Equal(t, populatedAuthContextJSONReencoded, encoded)
}

func TestAuthContextWire_ZeroRoundTrip(t *testing.T) {
	got := decodeWireAuthContext(t, zeroAuthContextJSON)
	assert.Equal(t, AuthContext{}, got)

	encoded := encodeWireAuthContext(t, got)
	assert.Equal(t, zeroAuthContextJSONReencoded, encoded)
}

// TestAuthContextWire_DPoPJktRoundTrip is dpop_jkt's key in both directions: it decodes from the
// pre-#1089 format into DPoPJkt and nothing else, and encodes into the current flat wire order
// (#42 decision 14). A ceremony written before it existed decodes it as "", which reads as a code
// bound to no key, as that ceremony asked for none: the Reencoded literals above pin that.
func TestAuthContextWire_DPoPJktRoundTrip(t *testing.T) {
	const thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	want := populatedAuthContext(func(r *Request) {
		r.RequestedScope = "openid profile email"
		r.DPoPJkt = thumbprint
	})
	wire := strings.Replace(requestedScopeAuthContextJSON, `"DPoPJkt":""`, `"DPoPJkt":"`+thumbprint+`"`, 1)
	require.NotEqual(t, requestedScopeAuthContextJSON, wire)
	wantEncoded := strings.Replace(requestedScopeAuthContextJSONReencoded, `"DPoPJkt":""`, `"DPoPJkt":"`+thumbprint+`"`, 1)
	require.NotEqual(t, requestedScopeAuthContextJSONReencoded, wantEncoded)

	got := decodeWireAuthContext(t, wire)
	assert.Equal(t, want, got)

	encoded := encodeWireAuthContext(t, got)
	assert.Equal(t, wantEncoded, encoded)
}

// TestAuthContextWire_SafeModeRoundTrip is goiabada_safe_mode's key in both directions: it decodes
// from the pre-#1089 format into SafeMode and nothing else, and encodes into the current flat wire
// order (#816). A ceremony written before it existed decodes it as false, a sign-in drawn as usual,
// which the Reencoded literals above pin.
func TestAuthContextWire_SafeModeRoundTrip(t *testing.T) {
	want := populatedAuthContext(func(r *Request) {
		r.RequestedScope = "openid profile email"
		r.SafeMode = true
	})
	wire := strings.Replace(requestedScopeAuthContextJSON, `"SafeMode":false`, `"SafeMode":true`, 1)
	require.NotEqual(t, requestedScopeAuthContextJSON, wire)
	wantEncoded := strings.Replace(requestedScopeAuthContextJSONReencoded, `"SafeMode":false`, `"SafeMode":true`, 1)
	require.NotEqual(t, requestedScopeAuthContextJSONReencoded, wantEncoded)

	got := decodeWireAuthContext(t, wire)
	assert.Equal(t, want, got)

	encoded := encodeWireAuthContext(t, got)
	assert.Equal(t, wantEncoded, encoded)
}

// TestAuthContextWire_RememberBrowserMaxDaysRoundTrip pins RememberBrowserMaxDays in both
// directions: a positive ceiling round-trips under its explicit wire key beside TargetAcrLevel,
// while a legacy ceremony without the key decodes as 0 (no permission) (#1168 decision 6).
func TestAuthContextWire_RememberBrowserMaxDaysRoundTrip(t *testing.T) {
	want := populatedAuthContext(func(r *Request) {
		r.RequestedScope = "openid profile email"
		r.RememberBrowserMaxDays = 30
	})
	wire := strings.Replace(requestedScopeAuthContextJSONReencoded, `"RememberBrowserMaxDays":0`, `"RememberBrowserMaxDays":30`, 1)
	require.NotEqual(t, requestedScopeAuthContextJSONReencoded, wire)

	got := decodeWireAuthContext(t, wire)
	assert.Equal(t, want, got)
	assert.Equal(t, 30, got.Request().RememberBrowserMaxDays)

	encoded := encodeWireAuthContext(t, got)
	assert.Equal(t, wire, encoded)

	legacy := decodeWireAuthContext(t, populatedAuthContextJSON)
	assert.Equal(t, 0, legacy.Request().RememberBrowserMaxDays, "an older stored ceremony without RememberBrowserMaxDays decodes as 0")
}

// TestAuthContextWire_RequestedScopeRoundTrip decodes the pre-#1089 RequestedScope literal into
// RequestedScope and nothing else, and re-encodes it into the current flat wire order.
func TestAuthContextWire_RequestedScopeRoundTrip(t *testing.T) {
	want := populatedAuthContext(func(r *Request) {
		r.RequestedScope = "openid profile email"
	})

	got := decodeWireAuthContext(t, requestedScopeAuthContextJSON)
	assert.Equal(t, want, got)

	encoded := encodeWireAuthContext(t, got)
	assert.Equal(t, requestedScopeAuthContextJSONReencoded, encoded)
}

// TestAuthContextWire_EveryFieldRoundTrip fills every field of Request and every attempt field of
// AuthContext and round-trips through Store's encoding, proving no field of either type is left
// out of what is stored or lost when read back.
func TestAuthContextWire_EveryFieldRoundTrip(t *testing.T) {
	want := fillEveryField(t)

	encoded := encodeWireAuthContext(t, *want)
	got := decodeWireAuthContext(t, encoded)
	assert.Equal(t, *want, got)
	assert.Equal(t, want.Request(), got.Request())
}

// TestAuthContextWire_NoExportedJSONMethods pins that AuthContext exposes no JSON marshaling or
// unmarshaling methods and that decoding JSON directly into an existing AuthContext cannot rewrite
// its authorization request (#1089 decision 6).
func TestAuthContextWire_NoExportedJSONMethods(t *testing.T) {
	ptrType := reflect.TypeOf(&AuthContext{})
	assert.False(t, ptrType.Implements(reflect.TypeOf((*json.Marshaler)(nil)).Elem()),
		"AuthContext must not implement json.Marshaler")
	assert.False(t, ptrType.Implements(reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()),
		"AuthContext must not implement json.Unmarshaler")

	existing := NewAuthContext(Request{
		CeremonyID: "ceremony-1",
		ClientID:   "original-client",
	})
	require.NoError(t, json.Unmarshal([]byte(`{"CeremonyId":"tampered-id","ClientId":"tampered-client"}`), existing))
	assert.Equal(t, "ceremony-1", existing.Request().CeremonyID,
		"decoding JSON into an existing AuthContext must not overwrite its request")
	assert.Equal(t, "original-client", existing.Request().ClientID,
		"decoding JSON into an existing AuthContext must not overwrite its request")
}

// TestAuthContextWire_EveryFieldDeclaresItsKey holds every stored field of Request and AuthContext
// to an explicit json tag naming the key the Reencoded literal carries for it, in the order the
// private wire form declares them (Request's fields, then AuthContext's attempt fields), and with
// no option. The round trips above prove the bytes; this proves they no longer rest on the Go field
// names, so respelling a field cannot change the key a ceremony in flight is stored under (#482
// decision 5). A field added without a tag fails here before anyone has to notice the key.
func TestAuthContextWire_EveryFieldDeclaresItsKey(t *testing.T) {
	decoder := json.NewDecoder(bytes.NewReader([]byte(zeroAuthContextJSONReencoded)))
	var stored []string
	_, err := decoder.Token()
	require.NoError(t, err)
	for decoder.More() {
		key, err := decoder.Token()
		require.NoError(t, err)
		stored = append(stored, key.(string))
		var value json.RawMessage
		require.NoError(t, decoder.Decode(&value))
	}

	requestType := reflect.TypeOf(Request{})
	contextType := reflect.TypeOf(AuthContext{})
	declared := make([]string, 0, requestType.NumField()+contextType.NumField())

	for i := range requestType.NumField() {
		field := requestType.Field(i)
		assert.Truef(t, field.IsExported(), "Request.%s must be exported so Store encodes it", field.Name)
		tag, ok := field.Tag.Lookup("json")
		assert.Truef(t, ok, "Request.%s declares no json tag, so its Go name is its stored key", field.Name)
		declared = append(declared, tag)
	}

	sawRequestField := false
	for i := range contextType.NumField() {
		field := contextType.Field(i)
		if field.Name == "request" && field.Type == requestType {
			assert.False(t, field.IsExported(), "AuthContext.request must be unexported")
			sawRequestField = true
			continue
		}
		assert.Truef(t, field.IsExported(), "AuthContext.%s must be exported so Store encodes it", field.Name)
		tag, ok := field.Tag.Lookup("json")
		assert.Truef(t, ok, "AuthContext.%s declares no json tag, so its Go name is its stored key", field.Name)
		declared = append(declared, tag)
	}
	assert.True(t, sawRequestField, "AuthContext must hold its request in an unexported request Request field")
	assert.Equal(t, stored, declared)

	// Nested remembered-browser attempt structs must also declare explicit json tags with no options.
	for _, nested := range []reflect.Type{
		reflect.TypeOf(RememberBrowserOffer{}),
		reflect.TypeOf(RememberBrowserOptIn{}),
		reflect.TypeOf(RememberBrowserSkip{}),
		reflect.TypeOf(RememberBrowserBoundSkip{}),
	} {
		for i := range nested.NumField() {
			field := nested.Field(i)
			assert.Truef(t, field.IsExported(), "%s.%s must be exported so Store encodes it", nested.Name(), field.Name)
			tag, ok := field.Tag.Lookup("json")
			assert.Truef(t, ok, "%s.%s must declare an explicit json tag", nested.Name(), field.Name)
			assert.NotEmptyf(t, tag, "%s.%s json tag must not be empty", nested.Name(), field.Name)
			assert.NotContainsf(t, tag, ",", "%s.%s json tag must declare no options", nested.Name(), field.Name)
		}
	}
}

// TestAuthContextWire_RememberBrowserAttemptFieldsRoundTrip verifies legacy decoding fails closed
// and populated password generations, offers, opt-in evidence, opaque skip references, and spent
// flags round-trip through Store's wire encoding without secrets and with redaction (#1172
// decisions 3 and 4).
func TestAuthContextWire_RememberBrowserAttemptFieldsRoundTrip(t *testing.T) {
	legacy := decodeWireAuthContext(t, populatedAuthContextJSON)
	assert.Nil(t, legacy.Level1AuthStateGeneration, "legacy ceremony without first-proof auth generation decodes nil")
	assert.Nil(t, legacy.Level1Level2Generation, "legacy ceremony without first-proof level-2 generation decodes nil")
	assert.Empty(t, legacy.RememberBrowserRevision, "legacy ceremony without revision decodes empty")
	assert.Nil(t, legacy.RememberBrowserOffer)
	assert.Nil(t, legacy.RememberBrowserOptIn)
	assert.Nil(t, legacy.RememberBrowserSkip)
	assert.False(t, legacy.RememberBrowserSpent)
	assert.False(t, legacy.RememberBrowserSkipAttempted)
	assert.Nil(t, legacy.RememberBrowserBoundSkip)
	assert.False(t, legacy.HasRememberedBrowserState())
	_, ok := legacy.RememberBrowserExpectation()
	assert.False(t, ok, "legacy ceremony with empty revision fails closed")

	t.Run("ZeroFirstProofGenerationsRoundTripDistinctFromNil", func(t *testing.T) {
		zeroAuth := int64(0)
		zeroOTP := int64(0)
		ac := populatedAuthContext(func(r *Request) { r.RememberBrowserMaxDays = 30 })
		ac.AuthState = AuthStateLevel1Completed
		ac.Level1AuthStateGeneration = &zeroAuth
		ac.Level1Level2Generation = &zeroOTP
		ac.RememberBrowserRevision = "rev-zero-gen"

		encoded := encodeWireAuthContext(t, ac)
		assert.Contains(t, encoded, `"AuthState":"level1_password_completed"`)
		assert.Contains(t, encoded, `"PasswordAuthStateGeneration":0`)
		assert.Contains(t, encoded, `"PasswordOtpConfigGeneration":0`)
		got := decodeWireAuthContext(t, encoded)
		assert.Equal(t, AuthStateLevel1Completed, got.AuthState)
		require.NotNil(t, got.Level1AuthStateGeneration)
		require.NotNil(t, got.Level1Level2Generation)
		assert.Equal(t, int64(0), *got.Level1AuthStateGeneration)
		assert.Equal(t, int64(0), *got.Level1Level2Generation)
		assert.Equal(t, "rev-zero-gen", got.RememberBrowserRevision)
	})

	t.Run("OfferAndOptInRoundTrip", func(t *testing.T) {
		pwdAt := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		otpAt := time.Date(2026, 12, 13, 12, 2, 0, 0, time.UTC)
		authGen := int64(4)
		otpGen := int64(0)

		ac := populatedAuthContext(func(r *Request) { r.RememberBrowserMaxDays = 30 })
		ac.Level1VerifiedAt = &pwdAt
		ac.Level1AuthStateGeneration = &authGen
		ac.Level1Level2Generation = &otpGen
		ac.RememberBrowserRevision = "rev-opt-in"
		ac.RememberBrowserOffer = &RememberBrowserOffer{OfferID: "offer-123", DisplayedDays: 14}
		ac.RememberBrowserOptIn = &RememberBrowserOptIn{
			OfferID:             "offer-123",
			DisplayedDays:       14,
			AcceptedDays:        7,
			ProofKind:           RememberBrowserProofKindPasswordAndExistingTOTP,
			PasswordVerifiedAt:  pwdAt,
			OTPVerifiedAt:       otpAt,
			AuthStateGeneration: &authGen,
			Level2Generation:    &otpGen,
		}

		encoded := encodeWireAuthContext(t, ac)
		assert.Contains(t, encoded, `"PasswordVerifiedAt":"2026-12-13T12:00:00Z"`)
		got := decodeWireAuthContext(t, encoded)
		assert.Equal(t, ac, got)
	})

	t.Run("OpaqueSkipReferenceRoundTripAndRedaction", func(t *testing.T) {
		refPayload := map[string]any{
			"user_id":               42,
			"management_id":         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"auth_state_generation": 3,
			"otp_config_generation": 2,
		}
		opaqueRef, err := NewOpaqueSkipReference(refPayload)
		require.NoError(t, err)
		require.True(t, opaqueRef.IsPresent())

		ac := populatedAuthContext(func(r *Request) { r.RememberBrowserMaxDays = 30 })
		ac.RememberBrowserRevision = "rev-skip"
		ac.RememberBrowserSkip = &RememberBrowserSkip{
			AttemptID: "skip-attempt-secret-id",
			Reference: opaqueRef,
		}

		encoded := encodeWireAuthContext(t, ac)
		got := decodeWireAuthContext(t, encoded)
		assert.Equal(t, ac, got)
		require.NotNil(t, got.RememberBrowserSkip)
		assert.True(t, got.RememberBrowserSkip.Reference.IsPresent())

		var decoded map[string]any
		require.NoError(t, got.RememberBrowserSkip.Reference.Decode(&decoded))
		assert.Equal(t, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", decoded["management_id"])

		assert.Equal(t, "[redacted]", got.RememberBrowserSkip.Reference.String())
		assert.Equal(t, "[redacted]", got.RememberBrowserSkip.Reference.GoString())
		assert.Equal(t, "[redacted]", got.RememberBrowserSkip.Reference.LogValue().String())
		assert.Equal(t, "[redacted]", got.RememberBrowserSkip.String())
		assert.Equal(t, "[redacted]", got.RememberBrowserSkip.GoString())
		assert.Equal(t, "[redacted]", got.RememberBrowserSkip.LogValue().String())
	})

	t.Run("OpaqueSkipReferenceFailsClosedOnNullOrInvalidShape", func(t *testing.T) {
		for _, raw := range []string{`null`, `{}`, `""`, `"string"`, `123`, `[]`, `true`} {
			var ref OpaqueSkipReference
			require.NoError(t, json.Unmarshal([]byte(raw), &ref), "raw=%s", raw)
			assert.Falsef(t, ref.IsPresent(), "shape %s must fail closed to empty", raw)
		}
		var malformed OpaqueSkipReference
		require.Error(t, json.Unmarshal([]byte(`{not-json`), &malformed))
		assert.False(t, malformed.IsPresent())
	})

	t.Run("BoundSkipRoundTripAndRedaction", func(t *testing.T) {
		pwdAt := time.Date(2026, 12, 13, 12, 0, 0, 123_000, time.UTC)
		authGen := int64(5)
		otpGen := int64(3)

		ac := populatedAuthContext(func(r *Request) { r.RememberBrowserMaxDays = 30 })
		ac.ACRLevel = record.ACRLevel2Optional
		ac.AuthMethods = CanonicalRememberedBrowserMethods
		ac.Level1VerifiedAt = &pwdAt
		ac.AuthenticatedAt = &pwdAt
		ac.AuthStateGeneration = authGen
		ac.Level2Generation = &otpGen
		ac.Level1AuthStateGeneration = &authGen
		ac.Level1Level2Generation = &otpGen
		ac.RememberBrowserRevision = "rev-bound-skip"
		ac.RememberBrowserSpent = true
		ac.RememberBrowserBoundSkip = &RememberBrowserBoundSkip{
			UserID:              ac.UserID,
			SessionIdentifier:   "sess-bound-1",
			ACRLevel:            record.ACRLevel2Optional,
			AuthMethods:         CanonicalRememberedBrowserMethods,
			PasswordVerifiedAt:  pwdAt,
			AuthenticatedAt:     pwdAt,
			ManagementID:        "cccccccccccccccccccccccccccccccc",
			AuthStateGeneration: &authGen,
			Level2Generation:    &otpGen,
		}

		encoded := encodeWireAuthContext(t, ac)
		got := decodeWireAuthContext(t, encoded)
		assert.Equal(t, ac, got)
		require.NotNil(t, got.RememberBrowserBoundSkip)
		assert.True(t, got.RememberBrowserBoundSkip.ValidForContext(&got))
		assert.Equal(t, "[redacted]", got.RememberBrowserBoundSkip.String())
		assert.Equal(t, "[redacted]", got.RememberBrowserBoundSkip.GoString())
		assert.Equal(t, "[redacted]", got.RememberBrowserBoundSkip.LogValue().String())
	})
}
