package ceremony

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two literals below are what AuthContext serialized to while this type lived in
// core/oauthprovider, captured from that tree before #339 moved it. They are the wire format of an
// in-flight ceremony: Store.SaveAuthContext marshals this struct to JSON and puts the string in
// the session, so a ceremony that began on the old binary is decoded by the new one, and
// the keys below are the whole of the contract between them. Each field declares its key with a json
// tag, which is the Go name the field had when these were captured, so a field is respelled without
// moving its key; TestAuthContextWire_EveryFieldDeclaresItsKey holds every field to one (#482).
//
// Both predate RequestedScope (#436), so they are now the decode side only: what a ceremony in
// flight across that deploy carries. RequestedScope decodes from them as "", and re-encoding
// appends the key, which the Reencoded literals pin.
const populatedAuthContextJSON = `{"ClientId":"client-one","RedirectURI":"https://rp.example/cb","ResponseType":"code","CodeChallengeMethod":"S256","CodeChallenge":"challenge","ResponseMode":"query","Scope":"openid profile","ConsentedScope":"openid","MaxAge":"300","AcrValuesFromAuthorizeRequest":"urn:goiabada:level2_optional","State":"state-value","Nonce":"nonce-value","UserAgent":"probe/1.0","IpAddress":"203.0.113.7","AcrLevel":"urn:goiabada:level1","AuthMethods":"pwd otp","UserId":42,"AuthState":"ready_to_issue_code","Prompt":"consent","AuthenticatedAt":"2026-09-15T12:34:56Z","IdTokenHintSub":"sub-value","Level1AuthCompleted":true,"AuthStateGeneration":3,"OtpConfigGeneration":7,"OTPKeyURL":"otpauth://totp/x","CeremonyId":"ceremony-1","UILocales":["pt-BR","en"],"DeferredErrorCode":"invalid_scope","DeferredErrorDescription":"bad scope","TargetAcrLevel":"urn:goiabada:level2_mandatory"}`

// No field carries omitempty, so every key is present even on a zero value. That is what makes
// the zero literal worth its place: a tag that renamed a key or added omitempty to any field shows
// up here, where the populated literal alone could miss a key whose value was empty.
const zeroAuthContextJSON = `{"ClientId":"","RedirectURI":"","ResponseType":"","CodeChallengeMethod":"","CodeChallenge":"","ResponseMode":"","Scope":"","ConsentedScope":"","MaxAge":"","AcrValuesFromAuthorizeRequest":"","State":"","Nonce":"","UserAgent":"","IpAddress":"","AcrLevel":"","AuthMethods":"","UserId":0,"AuthState":"","Prompt":"","AuthenticatedAt":null,"IdTokenHintSub":"","Level1AuthCompleted":false,"AuthStateGeneration":0,"OtpConfigGeneration":null,"OTPKeyURL":"","CeremonyId":"","UILocales":null,"DeferredErrorCode":"","DeferredErrorDescription":"","TargetAcrLevel":""}`

// The two literals above as this binary writes them back: identical but for the keys of the fields
// declared after them, appended last in the order the struct declares them: RequestedScope (#436),
// PasswordVerifiedAt and OTPClaimGeneration (#542), AdoptedSessionAuthTime (#538), RecoveryCodes
// (#257), KeepSignedIn (#743), DPoPJkt (#42) and SafeMode (#816). A key
// anywhere else would mean a field had moved.
const populatedAuthContextJSONReencoded = `{"ClientId":"client-one","RedirectURI":"https://rp.example/cb","ResponseType":"code","CodeChallengeMethod":"S256","CodeChallenge":"challenge","ResponseMode":"query","Scope":"openid profile","ConsentedScope":"openid","MaxAge":"300","AcrValuesFromAuthorizeRequest":"urn:goiabada:level2_optional","State":"state-value","Nonce":"nonce-value","UserAgent":"probe/1.0","IpAddress":"203.0.113.7","AcrLevel":"urn:goiabada:level1","AuthMethods":"pwd otp","UserId":42,"AuthState":"ready_to_issue_code","Prompt":"consent","AuthenticatedAt":"2026-09-15T12:34:56Z","IdTokenHintSub":"sub-value","Level1AuthCompleted":true,"AuthStateGeneration":3,"OtpConfigGeneration":7,"OTPKeyURL":"otpauth://totp/x","CeremonyId":"ceremony-1","UILocales":["pt-BR","en"],"DeferredErrorCode":"invalid_scope","DeferredErrorDescription":"bad scope","TargetAcrLevel":"urn:goiabada:level2_mandatory","RequestedScope":"","PasswordVerifiedAt":null,"OtpClaimGeneration":null,"AdoptedSessionAuthTime":null,"RecoveryCodes":null,"KeepSignedIn":null,"DPoPJkt":"","SafeMode":false}`

const zeroAuthContextJSONReencoded = `{"ClientId":"","RedirectURI":"","ResponseType":"","CodeChallengeMethod":"","CodeChallenge":"","ResponseMode":"","Scope":"","ConsentedScope":"","MaxAge":"","AcrValuesFromAuthorizeRequest":"","State":"","Nonce":"","UserAgent":"","IpAddress":"","AcrLevel":"","AuthMethods":"","UserId":0,"AuthState":"","Prompt":"","AuthenticatedAt":null,"IdTokenHintSub":"","Level1AuthCompleted":false,"AuthStateGeneration":0,"OtpConfigGeneration":null,"OTPKeyURL":"","CeremonyId":"","UILocales":null,"DeferredErrorCode":"","DeferredErrorDescription":"","TargetAcrLevel":"","RequestedScope":"","PasswordVerifiedAt":null,"OtpClaimGeneration":null,"AdoptedSessionAuthTime":null,"RecoveryCodes":null,"KeepSignedIn":null,"DPoPJkt":"","SafeMode":false}`

// A ceremony written by this binary, with RequestedScope set, which is the shape every context
// minted after #436 carries.
const requestedScopeAuthContextJSON = `{"ClientId":"client-one","RedirectURI":"https://rp.example/cb","ResponseType":"code","CodeChallengeMethod":"S256","CodeChallenge":"challenge","ResponseMode":"query","Scope":"openid profile","ConsentedScope":"openid","MaxAge":"300","AcrValuesFromAuthorizeRequest":"urn:goiabada:level2_optional","State":"state-value","Nonce":"nonce-value","UserAgent":"probe/1.0","IpAddress":"203.0.113.7","AcrLevel":"urn:goiabada:level1","AuthMethods":"pwd otp","UserId":42,"AuthState":"ready_to_issue_code","Prompt":"consent","AuthenticatedAt":"2026-09-15T12:34:56Z","IdTokenHintSub":"sub-value","Level1AuthCompleted":true,"AuthStateGeneration":3,"OtpConfigGeneration":7,"OTPKeyURL":"otpauth://totp/x","CeremonyId":"ceremony-1","UILocales":["pt-BR","en"],"DeferredErrorCode":"invalid_scope","DeferredErrorDescription":"bad scope","TargetAcrLevel":"urn:goiabada:level2_mandatory","RequestedScope":"openid profile email","PasswordVerifiedAt":null,"OtpClaimGeneration":null,"AdoptedSessionAuthTime":null,"RecoveryCodes":null,"KeepSignedIn":null,"DPoPJkt":"","SafeMode":false}`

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
	ac.OTPConfigGeneration = &otpConfigGeneration
	ac.OTPKeyURL = "otpauth://totp/x"
	return *ac
}

// TestAuthContextWire_PopulatedRoundTrip decodes a pre-move ceremony and re-encodes it, and both
// halves are load-bearing. encoding/json discards a key with no matching field, so decoding alone
// still passes after a field is deleted -- which is precisely the value a ceremony in flight across
// a deployment would lose. Encoding alone still passes after a field is added.
func TestAuthContextWire_PopulatedRoundTrip(t *testing.T) {
	var got AuthContext
	require.NoError(t, json.Unmarshal([]byte(populatedAuthContextJSON), &got))
	assert.Equal(t, populatedAuthContext(), got)

	encoded, err := json.Marshal(&got)
	require.NoError(t, err)
	assert.Equal(t, populatedAuthContextJSONReencoded, string(encoded))
}

func TestAuthContextWire_ZeroRoundTrip(t *testing.T) {
	var got AuthContext
	require.NoError(t, json.Unmarshal([]byte(zeroAuthContextJSON), &got))
	assert.Equal(t, AuthContext{}, got)

	encoded, err := json.Marshal(&got)
	require.NoError(t, err)
	assert.Equal(t, zeroAuthContextJSONReencoded, string(encoded))
}

// TestAuthContextWire_DPoPJktRoundTrip is dpop_jkt's key in both directions: it decodes into DPoPJkt
// and nothing else, and encodes back byte for byte (#42 decision 14). A ceremony written before it
// existed decodes it as "", which reads as a code bound to no key, as that ceremony asked for none:
// the Reencoded literals above pin that.
func TestAuthContextWire_DPoPJktRoundTrip(t *testing.T) {
	const thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
	want := populatedAuthContext(func(r *Request) {
		r.RequestedScope = "openid profile email"
		r.DPoPJkt = thumbprint
	})
	wire := strings.Replace(requestedScopeAuthContextJSON, `"DPoPJkt":""`, `"DPoPJkt":"`+thumbprint+`"`, 1)
	require.NotEqual(t, requestedScopeAuthContextJSON, wire)

	var got AuthContext
	require.NoError(t, json.Unmarshal([]byte(wire), &got))
	assert.Equal(t, want, got)

	encoded, err := json.Marshal(&got)
	require.NoError(t, err)
	assert.Equal(t, wire, string(encoded))
}

// TestAuthContextWire_SafeModeRoundTrip is goiabada_safe_mode's key in both directions: it decodes
// into SafeMode and nothing else, and encodes back byte for byte (#816). A ceremony written before it
// existed decodes it as false, a sign-in drawn as usual, which the Reencoded literals above pin.
func TestAuthContextWire_SafeModeRoundTrip(t *testing.T) {
	want := populatedAuthContext(func(r *Request) {
		r.RequestedScope = "openid profile email"
		r.SafeMode = true
	})
	wire := strings.Replace(requestedScopeAuthContextJSON, `"SafeMode":false`, `"SafeMode":true`, 1)
	require.NotEqual(t, requestedScopeAuthContextJSON, wire)

	var got AuthContext
	require.NoError(t, json.Unmarshal([]byte(wire), &got))
	assert.Equal(t, want, got)

	encoded, err := json.Marshal(&got)
	require.NoError(t, err)
	assert.Equal(t, wire, string(encoded))
}

// TestAuthContextWire_RequestedScopeRoundTrip is the new format in both directions: the key
// decodes into RequestedScope and nothing else, and the value encodes back byte for byte.
func TestAuthContextWire_RequestedScopeRoundTrip(t *testing.T) {
	want := populatedAuthContext(func(r *Request) {
		r.RequestedScope = "openid profile email"
	})

	var got AuthContext
	require.NoError(t, json.Unmarshal([]byte(requestedScopeAuthContextJSON), &got))
	assert.Equal(t, want, got)

	encoded, err := json.Marshal(&got)
	require.NoError(t, err)
	assert.Equal(t, requestedScopeAuthContextJSON, string(encoded))
}

// TestAuthContextWire_EveryFieldDeclaresItsKey holds every field to an explicit json tag naming the
// key the Reencoded literal carries for it, in the order the struct declares them, and with no
// option. The round trips above prove the bytes; this proves they no longer rest on the Go field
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

	contextType := reflect.TypeOf(AuthContext{})
	declared := make([]string, 0, contextType.NumField())
	for i := range contextType.NumField() {
		field := contextType.Field(i)
		tag, ok := field.Tag.Lookup("json")
		assert.True(t, ok, "AuthContext.%s declares no json tag, so its Go name is its stored key", field.Name)
		declared = append(declared, tag)
	}
	assert.Equal(t, stored, declared)
}
