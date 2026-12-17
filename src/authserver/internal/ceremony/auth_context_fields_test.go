package ceremony

import (
	"reflect"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// restartedTo names the two attempt fields a restart does not leave at their zero value: the
// state it restarts into, and the working scope it puts back from the request. Every other attempt
// field is zero after Restart.
func restartedTo(filled *AuthContext) map[string]any {
	return map[string]any{
		"AuthState": AuthStateRequiresLevel1,
		"Scope":     filled.Request().RequestedScope,
	}
}

// fillStructFields gives every exported field of the struct pointed to by ptr (other than
// skipField) a non-zero value derived from its name and position, the same on every call, so two
// calls produce equal values sharing no memory. A kind it does not know fails the test rather than
// being skipped, so a new field of a new kind is filled before it can slip past a Restart or wire
// round-trip test.
func fillStructFields(t *testing.T, ptr any, skipField string) {
	t.Helper()
	value := reflect.ValueOf(ptr).Elem()
	typ := value.Type()
	for i := range value.NumField() {
		structField := typ.Field(i)
		if skipField != "" && structField.Name == skipField {
			continue
		}
		require.Truef(t, structField.IsExported(), "%s.%s is unexported; cannot fill", typ.Name(), structField.Name)
		field := value.Field(i)
		name := structField.Name
		switch {
		case field.Kind() == reflect.String:
			field.SetString(name + "-value")
		case field.Kind() == reflect.Int:
			field.SetInt(int64(i + 1))
		case field.Kind() == reflect.Int64:
			field.SetInt(int64(i + 1))
		case field.Kind() == reflect.Bool:
			field.SetBool(true)
		case field.Type() == reflect.TypeOf(&time.Time{}):
			instant := time.Date(2026, 9, 29, 12, 0, i, 0, time.UTC)
			field.Set(reflect.ValueOf(&instant))
		case field.Type() == reflect.TypeOf(new(int64)):
			number := int64(100 + i)
			field.Set(reflect.ValueOf(&number))
		case field.Type() == reflect.TypeOf(new(bool)):
			answer := true
			field.Set(reflect.ValueOf(&answer))
		case field.Type() == reflect.TypeOf([]string{}):
			field.Set(reflect.ValueOf([]string{name + "-a", name + "-b"}))
		case field.Type() == reflect.TypeOf(&RememberBrowserOffer{}):
			field.Set(reflect.ValueOf(&RememberBrowserOffer{
				OfferID:       name + "-offer-id",
				DisplayedDays: 14,
			}))
		case field.Type() == reflect.TypeOf(&RememberBrowserOptIn{}):
			pwdAt := time.Date(2026, 9, 29, 12, 0, i, 0, time.UTC)
			otpAt := pwdAt.Add(time.Minute)
			authGen := int64(200 + i)
			otpGen := int64(300 + i)
			field.Set(reflect.ValueOf(&RememberBrowserOptIn{
				OfferID:             name + "-offer-id",
				DisplayedDays:       14,
				AcceptedDays:        7,
				ProofKind:           RememberBrowserProofKindPasswordAndExistingTOTP,
				PasswordVerifiedAt:  pwdAt,
				OTPVerifiedAt:       otpAt,
				AuthStateGeneration: &authGen,
				Level2Generation:    &otpGen,
			}))
		case field.Type() == reflect.TypeOf(&RememberBrowserSkip{}):
			ref, err := NewOpaqueSkipReference(map[string]any{
				"user_id":               42,
				"management_id":         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"auth_state_generation": 3,
				"otp_config_generation": 2,
			})
			require.NoError(t, err)
			field.Set(reflect.ValueOf(&RememberBrowserSkip{
				AttemptID: name + "-attempt-id",
				Reference: ref,
			}))
		case field.Type() == reflect.TypeOf(&RememberBrowserBoundSkip{}):
			pwdAt := time.Date(2026, 9, 29, 12, 0, i, 0, time.UTC)
			authGen := int64(200 + i)
			otpGen := int64(300 + i)
			field.Set(reflect.ValueOf(&RememberBrowserBoundSkip{
				UserID:              42,
				SessionIdentifier:   name + "-session-id",
				ACRLevel:            record.ACRLevel2Optional,
				AuthMethods:         canonicalRememberedBrowserMethods,
				PasswordVerifiedAt:  pwdAt,
				AuthenticatedAt:     pwdAt,
				ManagementID:        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				AuthStateGeneration: &authGen,
				Level2Generation:    &otpGen,
			}))
		default:
			t.Fatalf("fillStructFields does not know how to fill %s.%s of type %s", typ.Name(), name, field.Type())
		}
		require.Falsef(t, field.IsZero(), "%s.%s was left at its zero value", typ.Name(), name)
	}
}

// fillEveryField builds an AuthContext with every field of Request and every attempt field of
// AuthContext set to a deterministic non-zero value. Two calls produce equal contexts sharing no
// memory.
func fillEveryField(t *testing.T) *AuthContext {
	t.Helper()
	var req Request
	fillStructFields(t, &req, "")
	ac := NewAuthContext(req)
	fillStructFields(t, ac, "request")
	return ac
}

// TestRestart_KeepsTheRequestAndDiscardsTheAttempt holds Restart to the split the two types define:
// Request lives in AuthContext's unexported request field and survives a restart unchanged, while
// every exported field on AuthContext is an attempt field and is zeroed (except AuthState and
// Scope, which restartedTo names) (#436, #1089).
func TestRestart_KeepsTheRequestAndDiscardsTheAttempt(t *testing.T) {
	restarted := fillEveryField(t)
	filled := fillEveryField(t)
	require.NotEqual(t, filled.Scope, filled.Request().RequestedScope,
		"the working scope must differ from the requested one, or restoring it proves nothing")

	restarted.Restart()

	assert.Equal(t, filled.Request(), restarted.Request(), "every request field must survive a restart")

	nonZero := restartedTo(filled)
	after := reflect.ValueOf(restarted).Elem()
	afterType := after.Type()
	for i := range after.NumField() {
		field := afterType.Field(i)
		if field.Name == "request" {
			continue
		}
		if want, ok := nonZero[field.Name]; ok {
			assert.Equalf(t, want, after.Field(i).Interface(), "attempt field %s after a restart", field.Name)
			continue
		}
		assert.Truef(t, after.Field(i).IsZero(),
			"attempt field %s must be discarded by a restart, got %v", field.Name, after.Field(i).Interface())
	}
}

// TestRestart_ALegacyContextRestartsWithAnEmptyScope restarts a context written before
// RequestedScope existed. It decodes as "", so the scope restored from it is empty too, and
// /auth/completed answers that access_denied. Falling back to the narrowed Scope instead would
// hand the first user's narrowing to whoever completes the second pass, which is what RequestedScope
// was added to stop, so the empty scope is the intended outcome and not an accident (#436).
func TestRestart_ALegacyContextRestartsWithAnEmptyScope(t *testing.T) {
	ac := decodeWireAuthContext(t, populatedAuthContextJSON)
	require.Equal(t, "openid profile", ac.Scope)
	require.Equal(t, "openid", ac.ConsentedScope)
	require.Empty(t, ac.Request().RequestedScope)

	ac.Restart()

	want := NewAuthContext(Request{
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
	})
	want.AuthState = AuthStateRequiresLevel1
	assert.Equal(t, *want, ac)
}
