package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/dpop"
	"github.com/leodip/goiabada/authserver/internal/dpop/dpoptest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// RequireRecentAuthentication is the step-up route guard (#782 decision 1): it admits a token whose
// sign-in is no older than the maximum age and at least the minimum level, and refuses any other
// with RFC 9470 section 3's challenge, 401 insufficient_user_authentication carrying the acr_values
// and max_age the caller signs in again with, and the API envelope's
// INSUFFICIENT_USER_AUTHENTICATION. As every 401, it carries the DPoP challenge after the Bearer
// one, the error in the challenge of the scheme used. The account download mounts it with 300
// seconds and urn:goiabada:level2_optional, which these tests use.

const (
	stepUpDescription  = "This endpoint requires a more recent sign-in, or a stronger one."
	stepUpRequirements = `error="insufficient_user_authentication", error_description="` + stepUpDescription +
		`", acr_values="urn:goiabada:level2_optional", max_age="300"`
	challengeStepUp = `Bearer realm="goiabada", ` + stepUpRequirements + `, ` + dpopChallengeBare
)

var apiInsufficientUserAuthentication = chainAnswer{http.StatusUnauthorized, challengeStepUp,
	`{"error_code":"INSUFFICIENT_USER_AUTHENTICATION","error_description":"` + stepUpDescription + `"}`}

// stepUpNow is the guard's fixed clock.
var stepUpNow = time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC)

// stepUpToken is a console user's Account API token with the given claims added; a nil value
// leaves that claim out.
func stepUpToken(claims map[string]interface{}) oauth.JWTToken {
	token := oauth.JWTToken{Claims: map[string]interface{}{
		"sub": "u1", "client_id": builtin.AdminConsoleClientIdentifier, "scope": "openid authserver:manage-account",
	}}
	for name, value := range claims {
		if value != nil {
			token.Claims[name] = value
		}
	}
	return token
}

// signedInAgo is a token's auth_time claim, as JSON decoding hands it over, for a sign-in the given
// number of seconds before stepUpNow.
func signedInAgo(seconds int64) float64 {
	return float64(stepUpNow.Unix() - seconds)
}

// serveStepUpGuard runs the guard as the account download mounts it, and reports whether the next
// handler ran.
func serveStepUpGuard(t *testing.T, token *oauth.JWTToken) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/account/export", nil)
	if token != nil {
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), *token))
	}
	rr := httptest.NewRecorder()
	reached := false
	guard := NewBearerTokenForAPI(nil, ResourceProofs{}).RequireRecentAuthentication(300*time.Second, record.ACRLevel2Optional,
		func() time.Time { return stepUpNow })
	guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		_, _ = w.Write([]byte("admitted"))
	})).ServeHTTP(rr, req)
	return rr, reached
}

type amrMatrixCase struct {
	name          string
	present       bool
	amr           any
	wantChallenge bool
}

// sharedAMRMatrix holds the amr test cases shared by both RequireRecentAuthentication and
// RequireNoRememberedBrowser (#1171 decision 2). Every row names an independent expected decision:
// challenge any case-sensitive whole element "remembered_browser" (even beside otp or mfa) and any
// present null, non-array or non-string member; allow an absent claim or any string array without
// that exact element.
var sharedAMRMatrix = []amrMatrixCase{
	// Challenged: exact whole element "remembered_browser" anywhere in the array.
	{"pwd and remembered_browser", true, []any{"pwd", "remembered_browser"}, true},
	{"remembered_browser alone", true, []any{"remembered_browser"}, true},
	{"remembered_browser before pwd", true, []any{"remembered_browser", "pwd"}, true},
	{"duplicate remembered_browser", true, []any{"pwd", "remembered_browser", "remembered_browser"}, true},
	{"contradictory otp with remembered_browser", true, []any{"pwd", "otp", "remembered_browser"}, true},
	{"contradictory mfa with remembered_browser", true, []any{"pwd", "mfa", "remembered_browser"}, true},
	{"contradictory recovery_code with remembered_browser", true, []any{"pwd", "recovery_code", "remembered_browser"}, true},
	// Challenged: present null, non-array, or any non-string member (fail closed).
	{"present null amr", true, nil, true},
	{"typed nil slice amr", true, ([]any)(nil), true},
	{"string instead of array", true, "pwd", true},
	{"remembered_browser string instead of array", true, "remembered_browser", true},
	{"number instead of array", true, float64(1), true},
	{"boolean instead of array", true, true, true},
	{"object instead of array", true, map[string]any{"pwd": true}, true},
	{"non-string number member", true, []any{"pwd", float64(1)}, true},
	{"non-string null member", true, []any{"pwd", nil}, true},
	{"non-string boolean member", true, []any{"pwd", false}, true},
	{"non-string nested array member", true, []any{"pwd", []any{"otp"}}, true},
	{"non-string object member", true, []any{"pwd", map[string]any{"m": "otp"}}, true},
	// Allowed: absent claim or string array without exact "remembered_browser".
	{"absent amr", false, nil, false},
	{"empty amr array", true, []any{}, false},
	{"ordinary optional pwd", true, []any{"pwd"}, false},
	{"genuine pwd and otp", true, []any{"pwd", "otp"}, false},
	{"genuine pwd and recovery_code", true, []any{"pwd", "recovery_code"}, false},
	{"genuine pwd, otp and mfa", true, []any{"pwd", "otp", "mfa"}, false},
	{"unfamiliar registered method", true, []any{"pwd", "hwk"}, false},
	{"uppercase case variant", true, []any{"pwd", "REMEMBERED_BROWSER"}, false},
	{"mixed case variant", true, []any{"pwd", "Remembered_Browser"}, false},
	{"substring prefix near match", true, []any{"pwd", "not_remembered_browser"}, false},
	{"substring suffix near match", true, []any{"pwd", "remembered_browser_v2"}, false},
	{"whitespace near match", true, []any{"pwd", "remembered_browser "}, false},
}

func TestRequireRecentAuthentication_AMRMatrix(t *testing.T) {
	for _, tc := range sharedAMRMatrix {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			token := stepUpToken(map[string]interface{}{
				"auth_time": signedInAgo(0),
				"acr":       "urn:goiabada:level2_optional",
			})
			if tc.present {
				token.Claims["amr"] = tc.amr
			}

			rr, reached := serveStepUpGuard(t, &token)

			if tc.wantChallenge {
				assertChainAnswer(t, apiInsufficientUserAuthentication, rr)
				assert.False(t, reached, "a refusal calls no next handler")
				require.Len(t, logs.Records(), 1, "one Warn record per refusal")
			} else {
				assertChainAnswer(t, answerAdmitted, rr)
				assert.True(t, reached)
				assert.Empty(t, logs.Records())
			}
		})
	}
}

func TestRequireRecentAuthentication_AdmitsARecentSignInAtTheLevelOrAbove(t *testing.T) {
	for _, tc := range []struct {
		name     string
		authTime float64
		acr      string
	}{
		{"signed in exactly 300 seconds ago at level2_optional", signedInAgo(300), "urn:goiabada:level2_optional"},
		{"signed in just now at level2_mandatory", signedInAgo(0), "urn:goiabada:level2_mandatory"},
		{"signed in 299 seconds ago at level2_mandatory", signedInAgo(299), "urn:goiabada:level2_mandatory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := stepUpToken(map[string]interface{}{"auth_time": tc.authTime, "acr": tc.acr})

			rr, reached := serveStepUpGuard(t, &token)

			assertChainAnswer(t, answerAdmitted, rr)
			assert.True(t, reached)
		})
	}
}

// Every refusal carries both parameters, whichever of the two was short, so a client signs in once
// and meets both.
func TestRequireRecentAuthentication_RefusesAnOldOrWeakOrUnreadableSignIn(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]interface{}
	}{
		{"signed in 301 seconds ago", map[string]interface{}{
			"auth_time": signedInAgo(301), "acr": "urn:goiabada:level2_optional"}},
		{"signed in an hour ago at level2_mandatory", map[string]interface{}{
			"auth_time": signedInAgo(3600), "acr": "urn:goiabada:level2_mandatory"}},
		{"signed in just now at level1", map[string]interface{}{
			"auth_time": signedInAgo(0), "acr": "urn:goiabada:level1"}},
		{"no acr", map[string]interface{}{
			"auth_time": signedInAgo(0), "acr": nil}},
		{"an acr this server does not know", map[string]interface{}{
			"auth_time": signedInAgo(0), "acr": "urn:goiabada:level3"}},
		{"an acr that is not a string", map[string]interface{}{
			"auth_time": signedInAgo(0), "acr": float64(2)}},
		{"no auth_time", map[string]interface{}{
			"auth_time": nil, "acr": "urn:goiabada:level2_optional"}},
		{"an auth_time that is not a number", map[string]interface{}{
			"auth_time": "1762516800", "acr": "urn:goiabada:level2_optional"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			token := stepUpToken(tc.claims)

			rr, reached := serveStepUpGuard(t, &token)

			assertChainAnswer(t, apiInsufficientUserAuthentication, rr)
			assert.False(t, reached, "a refusal calls no next handler")
			records := logs.Records()
			require.Len(t, records, 1, "one Warn record per refusal")
			assert.Equal(t, "rejecting bearer token: its sign-in is too old or too weak for the route", records[0].Message)
		})
	}
}

// No token in the context is a request that presented no bearer credential, answered as the other
// guards answer it.
func TestRequireRecentAuthentication_NoTokenIsTheMissingCredential(t *testing.T) {
	rr, reached := serveStepUpGuard(t, nil)

	assertChainAnswer(t, apiMissing, rr)
	assert.False(t, reached)
}

// The guard reads the clock on each request, not once when it is built.
func TestRequireRecentAuthentication_ReadsTheClockOnEachRequest(t *testing.T) {
	now := stepUpNow
	guard := NewBearerTokenForAPI(nil, ResourceProofs{}).RequireRecentAuthentication(300*time.Second, record.ACRLevel2Optional,
		func() time.Time { return now })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("admitted"))
	}))
	token := stepUpToken(map[string]interface{}{"auth_time": signedInAgo(0), "acr": "urn:goiabada:level2_optional"})
	serve := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/account/export", nil)
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
		rr := httptest.NewRecorder()
		guard.ServeHTTP(rr, req)
		return rr
	}

	assertChainAnswer(t, answerAdmitted, serve())
	now = stepUpNow.Add(301 * time.Second)
	logtest.CaptureSlog(t)
	assertChainAnswer(t, apiInsufficientUserAuthentication, serve())
}

// Another maximum age and level are the challenge's parameters: the guard is reusable in front of a
// later operation with its own.
func TestRequireRecentAuthentication_TheChallengeNamesTheGuardsOwnFigures(t *testing.T) {
	logtest.CaptureSlog(t)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/account/anything", nil)
	token := stepUpToken(map[string]interface{}{"auth_time": signedInAgo(0), "acr": "urn:goiabada:level2_optional"})
	req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
	rr := httptest.NewRecorder()

	NewBearerTokenForAPI(nil, ResourceProofs{}).RequireRecentAuthentication(10*time.Minute, record.ACRLevel2Mandatory,
		func() time.Time { return stepUpNow })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("the next handler ran for a level the guard refuses")
	})).ServeHTTP(rr, req)

	require.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Equal(t, `Bearer realm="goiabada", error="insufficient_user_authentication", error_description="`+
		stepUpDescription+`", acr_values="urn:goiabada:level2_mandatory", max_age="600", `+dpopChallengeBare,
		rr.Header().Get("WWW-Authenticate"))
}

// A token presented with the DPoP scheme is refused in the DPoP challenge, after the bare Bearer
// one (RFC 9470 section 3, RFC 9449 section 7.2), on each surface. The parse guard spent its proof,
// so signing the user in again means a new proof with the new token.
func TestRequireRecentAuthentication_ADPoPTokenIsRefusedInTheDPoPChallenge(t *testing.T) {
	key := dpoptest.RFC7517Key(t)
	api, userinfo := refusalAnswers(http.StatusUnauthorized,
		`Bearer realm="goiabada", `+dpopChallengeBare+`, `+stepUpRequirements,
		"INSUFFICIENT_USER_AUTHENTICATION", "insufficient_user_authentication", stepUpDescription)

	for surface, want := range map[string]chainAnswer{"api": api, "userinfo": userinfo} {
		t.Run(surface, func(t *testing.T) {
			logtest.CaptureSlog(t)
			store := newReplayStore()
			guards := dpopGuards(t, surface, dpopResourceBaseURL, store)
			chain := guards.JWTAuthorizationHeaderToContext()(guards.RequireRecentAuthentication(300*time.Second,
				record.ACRLevel2Optional, func() time.Time { return dpopNow })(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					t.Error("the next handler ran for a sign-in the guard refuses")
				})))
			rr := httptest.NewRecorder()

			chain.ServeHTTP(rr, dpopRequest("DPoP "+tokenBound, key.ResourceProof(t, "GET", dpopUserinfoURL, dpopNow, tokenBound)))

			assertChainAnswer(t, want, rr)
			assert.Equal(t, 1, store.count(), "the parse guard spent the proof")
		})
	}
}

// The guard in the chain the account download mounts: the client guard first, so another client's
// fresh or old token is CLIENT_NOT_ALLOWED and is never asked to sign the user in again, then the
// step-up guard.
func TestRequireRecentAuthentication_AfterTheClientGuard(t *testing.T) {
	guards := NewBearerTokenForAPI(nil, ResourceProofs{})
	chain := guards.RequireAdminConsoleClient()(guards.RequireRecentAuthentication(300*time.Second,
		record.ACRLevel2Optional, func() time.Time { return stepUpNow })(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("admitted")) })))

	for _, tc := range []struct {
		name     string
		clientID string
		authTime float64
		want     chainAnswer
	}{
		{"another client's old sign-in", "my-app", signedInAgo(3600), apiClientNotAllowed},
		{"another client's fresh sign-in", "my-app", signedInAgo(0), apiClientNotAllowed},
		{"the console's old sign-in", builtin.AdminConsoleClientIdentifier, signedInAgo(3600), apiInsufficientUserAuthentication},
		{"the console's fresh sign-in", builtin.AdminConsoleClientIdentifier, signedInAgo(0), answerAdmitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logtest.CaptureSlog(t)
			token := stepUpToken(map[string]interface{}{"auth_time": tc.authTime, "acr": "urn:goiabada:level2_optional",
				"client_id": tc.clientID})
			req := httptest.NewRequest(http.MethodGet, "/api/v1/account/export", nil)
			req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
			rr := httptest.NewRecorder()
			chain.ServeHTTP(rr, req)
			assertChainAnswer(t, tc.want, rr)
		})
	}
}

// serveAMRGuard runs RequireNoRememberedBrowser and reports whether the next handler ran.
func serveAMRGuard(t *testing.T, token *oauth.JWTToken) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/password", nil)
	if token != nil {
		req = req.WithContext(reqctx.WithBearerToken(req.Context(), *token))
	}
	rr := httptest.NewRecorder()
	reached := false
	guard := NewBearerTokenForAPI(nil, ResourceProofs{}).RequireNoRememberedBrowser()
	guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		_, _ = w.Write([]byte("admitted"))
	})).ServeHTTP(rr, req)
	return rr, reached
}

// RequireNoRememberedBrowser enforces the same shared AMR matrix as RequireRecentAuthentication,
// without imposing an age limit or ACR floor (#1171 decision 2).
func TestRequireNoRememberedBrowser_AMRMatrix(t *testing.T) {
	for _, tc := range sharedAMRMatrix {
		t.Run(tc.name, func(t *testing.T) {
			logs := logtest.CaptureSlog(t)
			// Deliberately old and at level1: RequireNoRememberedBrowser judges AMR alone.
			token := stepUpToken(map[string]interface{}{
				"auth_time": signedInAgo(7200),
				"acr":       "urn:goiabada:level1",
			})
			if tc.present {
				token.Claims["amr"] = tc.amr
			}

			rr, reached := serveAMRGuard(t, &token)

			if tc.wantChallenge {
				assertChainAnswer(t, apiInsufficientUserAuthentication, rr)
				assert.False(t, reached, "a refusal calls no next handler")
				require.Len(t, logs.Records(), 1, "one Warn record per refusal")
			} else {
				assertChainAnswer(t, answerAdmitted, rr)
				assert.True(t, reached)
				assert.Empty(t, logs.Records())
			}
		})
	}
}

// Machine grants (client_credentials) set sub to the client identifier and omit auth_time, acr,
// and amr (internal/issuance/grant_client_credentials.go). Because RequireNoRememberedBrowser
// discriminates solely on the amr claim, an absent amr keeps machine grants admitted.
func TestRequireNoRememberedBrowser_AdmitsMachineGrant(t *testing.T) {
	token := oauth.JWTToken{Claims: map[string]interface{}{
		"sub":       "provisioning-service",
		"client_id": "provisioning-service",
		"scope":     "authserver:manage-users",
	}}

	rr, reached := serveAMRGuard(t, &token)

	assertChainAnswer(t, answerAdmitted, rr)
	assert.True(t, reached)
}

// Missing bearer token in context answers 401 ACCESS_TOKEN_REQUIRED, matching the other guards.
func TestRequireNoRememberedBrowser_NoTokenIsTheMissingCredential(t *testing.T) {
	rr, reached := serveAMRGuard(t, nil)

	assertChainAnswer(t, apiMissing, rr)
	assert.False(t, reached)
}

// RequireNoRememberedBrowser puts the step-up error inside the DPoP challenge when the request
// presented a DPoP-bound token (RFC 9449 section 7.2, RFC 9470 section 3).
func TestRequireNoRememberedBrowser_DPoPChallengeFollowsUsedScheme(t *testing.T) {
	logtest.CaptureSlog(t)
	token := stepUpToken(map[string]interface{}{
		"amr": []any{"pwd", "remembered_browser"},
	})
	req := httptest.NewRequest(http.MethodPut, "/api/v1/account/password", nil)
	req = req.WithContext(reqctx.WithBearerToken(req.Context(), token))
	req = req.WithContext(reqctx.WithDPoPProof(req.Context(), &dpop.Proof{Thumbprint: "k"}))
	rr := httptest.NewRecorder()

	reached := false
	NewBearerTokenForAPI(nil, ResourceProofs{}).RequireNoRememberedBrowser()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
	})).ServeHTTP(rr, req)

	want := chainAnswer{
		http.StatusUnauthorized,
		`Bearer realm="goiabada", ` + dpopChallengeBare + `, ` + stepUpRequirements,
		`{"error_code":"INSUFFICIENT_USER_AUTHENTICATION","error_description":"` + stepUpDescription + `"}`,
	}
	assertChainAnswer(t, want, rr)
	assert.False(t, reached)
}

func TestSelectiveAdminVerificationWindow(t *testing.T) {
	for _, tc := range []struct {
		name      string
		enrolled  bool
		methods   []string
		qualifies bool
	}{
		{"password", false, []string{"pwd"}, true},
		{"authenticator", true, []string{"pwd", "otp"}, true},
		{"recovery", true, []string{"pwd", "recovery_code"}, true},
		{"skipped", true, []string{"pwd", "remembered_browser"}, false},
		{"password alone after enrollment", true, []string{"pwd"}, false},
		{"no proof", false, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := reqctx.WithSettings(t.Context(), &record.Settings{AdminVerification: record.AdminSelective})
			ctx = reqctx.WithActingUserID(ctx, 42)
			ctx = reqctx.WithActingUserOTP(ctx, tc.enrolled)
			ctx = reqctx.WithBearerToken(ctx, stepUpToken(map[string]any{"amr": tc.methods, "auth_time": signedInAgo(0)}))
			for _, step := range []struct {
				elapsed time.Duration
				path    string
			}{
				{0, "/clients/1/secret"},
				{10 * time.Minute, "/users/2/export"},
				{29 * time.Minute, "/clients/3/redirect-uris"},
				{1799 * time.Second, "/clients/4/secret"},
				{30 * time.Minute, "/clients/5/secret"},
			} {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, step.path, nil)
				assert.Equal(t, !tc.qualifies || step.elapsed >= 30*time.Minute, AdminVerificationDue(r, stepUpNow.Add(step.elapsed)), step.path)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		policy   string
		enrolled bool
		methods  []string
		wantDue  bool
	}{
		{"entry enrolled password only", record.AdminVerifyAtEntry, true, []string{"pwd"}, true},
		{"entry non-enrolled password only", record.AdminVerifyAtEntry, false, []string{"pwd"}, false},
		{"trust enrolled password only", record.AdminTrust, true, []string{"pwd"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := reqctx.WithSettings(t.Context(), &record.Settings{AdminVerification: tc.policy})
			ctx = reqctx.WithActingUserID(ctx, 42)
			ctx = reqctx.WithActingUserOTP(ctx, tc.enrolled)
			ctx = reqctx.WithBearerToken(ctx, stepUpToken(map[string]any{"amr": tc.methods, "auth_time": signedInAgo(0)}))
			for _, elapsed := range []time.Duration{0, 30 * time.Minute} {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/clients/1/secret", nil)
				assert.Equal(t, tc.wantDue, AdminVerificationDue(r, stepUpNow.Add(elapsed)), "elapsed=%s", elapsed)
			}
		})
	}
}
