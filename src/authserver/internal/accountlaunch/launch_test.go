package accountlaunch

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/encryption"
	"github.com/leodip/goiabada/authserver/internal/idtokenhint"
	"github.com/leodip/goiabada/authserver/internal/parkedrequest"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/oauth"
)

type fakeLaunchDB struct {
	clients map[string]*record.Client
	parked  map[string]*record.ParkedRequest
	nextID  int64
}

func newFakeLaunchDB(clients ...*record.Client) *fakeLaunchDB {
	m := make(map[string]*record.Client, len(clients))
	for _, c := range clients {
		m[c.ClientIdentifier] = c
	}
	return &fakeLaunchDB{
		clients: m,
		parked:  make(map[string]*record.ParkedRequest),
		nextID:  1,
	}
}

func (f *fakeLaunchDB) GetClientByClientIdentifier(_ context.Context, _ *sql.Tx, id string) (*record.Client, error) {
	c, ok := f.clients[id]
	if !ok {
		return nil, nil
	}
	cp := *c
	cp.AccountReturnURIs = nil
	return &cp, nil
}

func (f *fakeLaunchDB) ClientLoadAccountReturnURIs(_ context.Context, _ *sql.Tx, client *record.Client) error {
	if c, ok := f.clients[client.ClientIdentifier]; ok {
		client.AccountReturnURIs = append([]record.AccountReturnURI(nil), c.AccountReturnURIs...)
	}
	return nil
}

func (f *fakeLaunchDB) CreateParkedRequest(_ context.Context, _ *sql.Tx, pr *record.ParkedRequest) error {
	cp := *pr
	cp.ID = f.nextID
	f.nextID++
	f.parked[pr.Endpoint+":"+pr.HandleHash] = &cp
	return nil
}

func (f *fakeLaunchDB) GetParkedRequestByEndpointAndHandleHash(_ context.Context, _ *sql.Tx, endpoint, handleHash string, now time.Time) (*record.ParkedRequest, error) {
	pr, ok := f.parked[endpoint+":"+handleHash]
	if !ok || !pr.ExpiresAt.After(now) {
		return nil, nil
	}
	cp := *pr
	return &cp, nil
}

func (f *fakeLaunchDB) ClaimParkedRequest(_ context.Context, _ *sql.Tx, id int64) (bool, error) {
	for k, v := range f.parked {
		if v.ID == id {
			delete(f.parked, k)
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeLaunchDB) RunInTransaction(_ context.Context, fn func(tx *sql.Tx) error) error {
	return fn(nil)
}

type fakeTokenParser struct {
	tokens map[string]*oauth.JWTToken
}

func (p *fakeTokenParser) DecodeAndValidateTokenString(_ context.Context, token string, _ bool) (*oauth.JWTToken, error) {
	if tok, ok := p.tokens[token]; ok {
		return tok, nil
	}
	return nil, errors.New("invalid signature")
}

func newTestDataCipher(t *testing.T) *encryption.DataCipher {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	cipher, err := encryption.NewDataCipher(key)
	require.NoError(t, err)
	return cipher
}

func testSettings() *record.Settings {
	return &record.Settings{Issuer: "https://auth.example.com"}
}

func testClient(t *testing.T, cipher *encryption.DataCipher, secret string, returnURIs ...string) *record.Client {
	t.Helper()
	var encSecret []byte
	if secret != "" {
		var err error
		encSecret, err = cipher.Encrypt(secret)
		require.NoError(t, err)
	}
	uris := make([]record.AccountReturnURI, 0, len(returnURIs))
	for i, u := range returnURIs {
		uris = append(uris, record.AccountReturnURI{ID: int64(i + 1), ClientID: 7, URI: u})
	}
	return &record.Client{
		ID:                       7,
		ClientIdentifier:         "mobile-app",
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		ClientSecretEncrypted:    encSecret,
		RedirectURIs:             []record.RedirectURI{{URI: "https://app.example.com/callback"}},
		PostLogoutRedirectURIs:   []record.PostLogoutRedirectURI{{URI: "https://app.example.com/signed-out"}},
		AccountReturnURIs:        uris,
	}
}

func validIDToken(iss, aud, sub string, exp int64) *oauth.JWTToken {
	return &oauth.JWTToken{
		Header: map[string]any{"typ": "JWT", "alg": "RS256"},
		Claims: map[string]any{
			"iss": iss,
			"aud": aud,
			"sub": sub,
			"iat": float64(exp - 300),
			"exp": float64(exp),
		},
	}
}

func TestValidateLaunch_AcceptsExpiredAndEncryptedHintsAndDropsPrefill(t *testing.T) {
	cipher := newTestDataCipher(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	client := testClient(t, cipher, "super-secret-value-1234", "https://app.example.com/settings", "com.example.app:/account-done")
	db := newFakeLaunchDB(client)
	// Expired 2 hours ago, with NO sid claim — both must be accepted for account launches.
	expiredRaw := "signed.expired.hint"
	parser := &fakeTokenParser{
		tokens: map[string]*oauth.JWTToken{
			expiredRaw: validIDToken("https://auth.example.com", "mobile-app", "user-sub-1", now.Add(-2*time.Hour).Unix()),
		},
	}

	t.Run("signed expired hint with prefilled fields dropped", func(t *testing.T) {
		params := url.Values{
			"client_id":     {"mobile-app"},
			"id_token_hint": {expiredRaw},
			"return_to":     {"com.example.app:/account-done"},
			"state":         {"  keep-exact  "},
			"ui_locales":    {"pt-BR en"},
			"new_email":     {"evil@example.com"},
			"new_password":  {"pwned"},
			"username":      {"spoofed"},
		}
		lc, err := ValidateLaunch(context.Background(), db, testSettings(), params, parser, cipher, now)
		require.NoError(t, err)
		assert.Equal(t, "mobile-app", lc.ClientID)
		assert.Equal(t, "user-sub-1", lc.ExpectedSubject)
		assert.Equal(t, "com.example.app:/account-done", lc.ReturnTo)
		assert.True(t, lc.StatePresent)
		assert.Equal(t, "  keep-exact  ", lc.State)
		assert.Equal(t, "pt-BR en", lc.UILocales)
	})

	t.Run("encrypted JWE hint decrypts with client secret", func(t *testing.T) {
		jwe, err := idtokenhint.Encrypt(expiredRaw, "super-secret-value-1234")
		require.NoError(t, err)
		params := url.Values{
			"client_id":     {"mobile-app"},
			"id_token_hint": {jwe},
			"return_to":     {"https://app.example.com/settings"},
		}
		lc, err := ValidateLaunch(context.Background(), db, testSettings(), params, parser, cipher, now)
		require.NoError(t, err)
		assert.Equal(t, "user-sub-1", lc.ExpectedSubject)
		assert.False(t, lc.StatePresent)
	})
}

func TestValidateLaunch_Refusals(t *testing.T) {
	cipher := newTestDataCipher(t)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	settings := testSettings()
	baseClient := testClient(t, cipher, "secret", "https://app.example.com/settings")
	rawHint := "signed.good.hint"

	parser := &fakeTokenParser{
		tokens: map[string]*oauth.JWTToken{
			rawHint:     validIDToken(settings.Issuer, "mobile-app", "user-sub-1", now.Add(time.Hour).Unix()),
			"wrong-aud": validIDToken(settings.Issuer, "other-app", "user-sub-1", now.Add(time.Hour).Unix()),
			"access-tok": {
				Header: map[string]any{"typ": "at+jwt"},
				Claims: map[string]any{
					"iss": settings.Issuer, "aud": "mobile-app", "sub": "user-sub-1",
					"iat": float64(now.Unix()), "exp": float64(now.Add(time.Hour).Unix()),
				},
			},
			"future-nbf": {
				Header: map[string]any{"typ": "JWT"},
				Claims: map[string]any{
					"iss": settings.Issuer, "aud": "mobile-app", "sub": "user-sub-1",
					"iat": float64(now.Unix()), "nbf": float64(now.Add(time.Hour).Unix()),
					"exp": float64(now.Add(2 * time.Hour).Unix()),
				},
			},
			"no-exp": {
				Header: map[string]any{"typ": "JWT"},
				Claims: map[string]any{
					"iss": settings.Issuer, "aud": "mobile-app", "sub": "user-sub-1",
					"iat": float64(now.Unix()),
				},
			},
		},
	}

	tests := []struct {
		name    string
		client  *record.Client
		params  url.Values
		wantErr error
	}{
		{
			name:    "missing client_id",
			client:  baseClient,
			params:  url.Values{"id_token_hint": {rawHint}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "missing id_token_hint",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app"}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "bad signature",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {"tampered"}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "wrong aud",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {"wrong-aud"}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "access token rejected as hint",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {"access-tok"}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "future nbf rejected",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {"future-nbf"}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "missing exp rejected",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {"no-exp"}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "missing return_to",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {rawHint}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "unregistered return_to (even if in RedirectURIs)",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {rawHint}, "return_to": {"https://app.example.com/callback"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "zero Account return URIs refuses launch",
			client:  testClient(t, cipher, "secret"),
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {rawHint}, "return_to": {"https://app.example.com/signed-out"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name: "disabled client refused",
			client: func() *record.Client {
				c := testClient(t, cipher, "secret", "https://app.example.com/settings")
				c.Enabled = false
				return c
			}(),
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {rawHint}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name: "client without browser sign-in flow refused",
			client: func() *record.Client {
				c := testClient(t, cipher, "secret", "https://app.example.com/settings")
				c.AuthorizationCodeEnabled = false
				c.ClientCredentialsEnabled = true
				return c
			}(),
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {rawHint}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "repeated allowlisted parameter refused",
			client:  baseClient,
			params:  url.Values{"client_id": {"mobile-app", "mobile-app"}, "id_token_hint": {rawHint}, "return_to": {"https://app.example.com/settings"}},
			wantErr: ErrRepeatedParameter,
		},
		{
			name:   "state exceeding MaxStateLength refused",
			client: baseClient,
			params: url.Values{
				"client_id":     {"mobile-app"},
				"id_token_hint": {rawHint},
				"return_to":     {"https://app.example.com/settings"},
				"state":         {strings.Repeat("a", MaxStateLength+1)},
			},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:   "ui_locales exceeding MaxUILocalesLength refused",
			client: baseClient,
			params: url.Values{
				"client_id":     {"mobile-app"},
				"id_token_hint": {rawHint},
				"return_to":     {"https://app.example.com/settings"},
				"ui_locales":    {strings.Repeat("a", MaxUILocalesLength+1)},
			},
			wantErr: ErrInvalidLaunch,
		},
		{
			name:    "registered plain-HTTP off-loopback return_to refused",
			client:  testClient(t, cipher, "secret", "http://app.example.com/settings"),
			params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {rawHint}, "return_to": {"http://app.example.com/settings"}},
			wantErr: ErrInvalidReturnURI,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeLaunchDB(tc.client)
			_, err := ValidateLaunch(context.Background(), db, settings, tc.params, parser, cipher, now)
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.wantErr)
		})
	}
}

func TestParkAndResolveLaunch_RevalidatesOnGETAndConsumesOnce(t *testing.T) {
	cipher := newTestDataCipher(t)
	now := time.Now().UTC()
	settings := testSettings()
	client := testClient(t, cipher, "secret", "https://app.example.com/settings")
	db := newFakeLaunchDB(client)
	rawHint := "signed.good.hint"
	parser := &fakeTokenParser{
		tokens: map[string]*oauth.JWTToken{
			rawHint: validIDToken(settings.Issuer, "mobile-app", "user-sub-1", now.Add(time.Hour).Unix()),
		},
	}

	t.Run("invalid ParkLaunch inputs return error leaving parked store empty", func(t *testing.T) {
		freshDB := newFakeLaunchDB(client)
		for _, tc := range []struct {
			name    string
			params  url.Values
			wantErr error
		}{
			{
				name:    "missing client_id",
				params:  url.Values{"id_token_hint": {rawHint}, "return_to": {"https://app.example.com/settings"}},
				wantErr: ErrInvalidLaunch,
			},
			{
				name:    "unknown client",
				params:  url.Values{"client_id": {"no-such-client"}, "id_token_hint": {rawHint}, "return_to": {"https://app.example.com/settings"}},
				wantErr: ErrInvalidLaunch,
			},
			{
				name:    "unregistered return_to",
				params:  url.Values{"client_id": {"mobile-app"}, "id_token_hint": {rawHint}, "return_to": {"https://app.example.com/callback"}},
				wantErr: ErrInvalidLaunch,
			},
			{
				name:    "repeated parameter",
				params:  url.Values{"client_id": {"mobile-app", "mobile-app"}, "id_token_hint": {rawHint}, "return_to": {"https://app.example.com/settings"}},
				wantErr: ErrRepeatedParameter,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := ParkLaunch(context.Background(), freshDB, settings, tc.params)
				require.ErrorIs(t, err, tc.wantErr)
				assert.Empty(t, freshDB.parked)
			})
		}
	})

	t.Run("parks only allowlisted params, resolves once, and rejects replay", func(t *testing.T) {
		handle, err := ParkLaunch(context.Background(), db, settings, url.Values{
			"client_id":      {"mobile-app"},
			"id_token_hint":  {rawHint},
			"return_to":      {"https://app.example.com/settings"},
			"state":          {""},
			"new_email":      {"ignored@example.com"},
			"request_handle": {"injected"},
		})
		require.NoError(t, err)
		require.True(t, parkedrequest.IsWellFormedHandle(handle))

		// Verify parked form holds no prefill or request_handle.
		require.Len(t, db.parked, 1)
		for _, pr := range db.parked {
			parsed, parseErr := url.ParseQuery(pr.RequestForm)
			require.NoError(t, parseErr)
			assert.False(t, parsed.Has("new_email"))
			assert.False(t, parsed.Has("request_handle"))
			assert.True(t, parsed.Has("state"))
		}

		// Sibling param alongside request_handle is refused without consuming.
		_, err = ResolveLaunch(context.Background(), db, settings, url.Values{
			parkedrequest.HandleParameter: {handle},
			"client_id":                   {"mobile-app"},
		}, parser, cipher, now)
		require.ErrorIs(t, err, ErrParkedRequestUnavailable)

		// Duplicate request_handle is refused with ErrRepeatedParameter without consuming.
		_, err = ResolveLaunch(context.Background(), db, settings, url.Values{
			parkedrequest.HandleParameter: {handle, handle},
		}, parser, cipher, now)
		require.ErrorIs(t, err, ErrRepeatedParameter)
		require.Len(t, db.parked, 1)

		// Clean GET resolves and consumes the parked row.
		lc, err := ResolveLaunch(context.Background(), db, settings, url.Values{
			parkedrequest.HandleParameter: {handle},
		}, parser, cipher, now)
		require.NoError(t, err)
		assert.Equal(t, "user-sub-1", lc.ExpectedSubject)
		assert.True(t, lc.StatePresent)
		assert.Empty(t, lc.State)

		// Replay fails.
		_, err = ResolveLaunch(context.Background(), db, settings, url.Values{
			parkedrequest.HandleParameter: {handle},
		}, parser, cipher, now)
		require.ErrorIs(t, err, ErrParkedRequestUnavailable)
	})

	t.Run("client disabled during 5-minute parking window is refused on GET", func(t *testing.T) {
		handle, err := ParkLaunch(context.Background(), db, settings, url.Values{
			"client_id":     {"mobile-app"},
			"id_token_hint": {rawHint},
			"return_to":     {"https://app.example.com/settings"},
			"ui_locales":    {"pt-BR"},
		})
		require.NoError(t, err)

		// Disable client between POST and GET.
		client.Enabled = false
		t.Cleanup(func() { client.Enabled = true })

		_, parkedLocales, err := ResolveLaunchWithLocales(context.Background(), db, settings, url.Values{
			parkedrequest.HandleParameter: {handle},
		}, parser, cipher, now)
		require.ErrorIs(t, err, ErrInvalidLaunch)
		assert.Equal(t, "pt-BR", parkedLocales)
	})

	t.Run("return_to removed during 5-minute parking window is refused on GET", func(t *testing.T) {
		handle, err := ParkLaunch(context.Background(), db, settings, url.Values{
			"client_id":     {"mobile-app"},
			"id_token_hint": {rawHint},
			"return_to":     {"https://app.example.com/settings"},
		})
		require.NoError(t, err)

		orig := client.AccountReturnURIs
		client.AccountReturnURIs = nil
		t.Cleanup(func() { client.AccountReturnURIs = orig })

		_, err = ResolveLaunch(context.Background(), db, settings, url.Values{
			parkedrequest.HandleParameter: {handle},
		}, parser, cipher, now)
		require.ErrorIs(t, err, ErrInvalidLaunch)
	})
}

func TestBuildReturnURL(t *testing.T) {
	t.Run("replaces pre-existing status and state while keeping other registered query fields", func(t *testing.T) {
		got, err := BuildReturnURL(
			"https://app.example.com/settings?tab=security&status=old&state=old&flag",
			"opaque+1/2=3",
			true,
			StatusDone,
		)
		require.NoError(t, err)
		assert.Equal(t, "https://app.example.com/settings?tab=security&flag&status=done&state=opaque%2B1%2F2%3D3", got)
	})

	t.Run("custom mobile scheme with absent state", func(t *testing.T) {
		got, err := BuildReturnURL("com.example.app:/account-done", "", false, StatusCancelled)
		require.NoError(t, err)
		assert.Equal(t, "com.example.app:/account-done?status=cancelled", got)
	})

	t.Run("empty state present echoes state=", func(t *testing.T) {
		got, err := BuildReturnURL("https://app.example.com/settings", "", true, StatusDeleted)
		require.NoError(t, err)
		assert.Equal(t, "https://app.example.com/settings?status=deleted&state=", got)
	})

	t.Run("rejects non-coarse status values", func(t *testing.T) {
		_, err := BuildReturnURL("https://app.example.com/settings", "", false, ReturnStatus("email_changed"))
		assert.ErrorIs(t, err, ErrInvalidReturnStatus)
	})

	t.Run("rejects plain http off loopback", func(t *testing.T) {
		_, err := BuildReturnURL("http://app.example.com/settings", "", false, StatusDone)
		assert.ErrorIs(t, err, ErrInvalidReturnURI)
	})
}

func TestEvaluateCardAccess_FreshnessAndLoopGuard(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

	freshStrong := &record.UserSession{
		AuthTime:    now.Add(-2 * time.Minute),
		ACRLevel:    record.ACRLevel2Optional,
		AuthMethods: "pwd otp",
	}
	staleStrong := &record.UserSession{
		AuthTime:    now.Add(-10 * time.Minute),
		ACRLevel:    record.ACRLevel2Optional,
		AuthMethods: "pwd otp",
	}
	recentRemembered := &record.UserSession{
		AuthTime:    now.Add(-2 * time.Minute),
		ACRLevel:    record.ACRLevel2Optional,
		AuthMethods: "pwd remembered_browser",
	}

	t.Run("fresh strong session allowed", func(t *testing.T) {
		out := EvaluateCardAccess(freshStrong, "sub-1", "sub-1", now, 5*time.Minute, record.ACRLevel2Optional, false, false)
		assert.Equal(t, CardGuardAllow, out.Decision)
		assert.True(t, out.Freshness.Satisfied)
	})

	t.Run("stale strong session routes to fresh level 1 (P1)", func(t *testing.T) {
		out := EvaluateCardAccess(staleStrong, "sub-1", "sub-1", now, 5*time.Minute, record.ACRLevel2Optional, false, false)
		assert.Equal(t, CardGuardStepUp, out.Decision)
		assert.True(t, out.RequireFreshAuth)
		assert.False(t, out.Freshness.Recent)
	})

	t.Run("recent remembered_browser session adopts session for level-2 step-up", func(t *testing.T) {
		out := EvaluateCardAccess(recentRemembered, "sub-1", "sub-1", now, 5*time.Minute, record.ACRLevel2Optional, false, false)
		assert.Equal(t, CardGuardStepUp, out.Decision)
		assert.False(t, out.RequireFreshAuth)
		assert.True(t, out.Freshness.Recent)
		assert.True(t, out.Freshness.RememberedBrowser)
	})

	t.Run("Delete Account requires fresh flow proof even 5 seconds after fresh sign-in", func(t *testing.T) {
		out := EvaluateCardAccess(freshStrong, "sub-1", "sub-1", now, 5*time.Minute, record.ACRLevel2Optional, true, false)
		assert.Equal(t, CardGuardStepUp, out.Decision)
		assert.True(t, out.RequireFreshAuth)
	})

	t.Run("loop guard stops redirect loop when signed_in_again=1 still fails freshness (P1)", func(t *testing.T) {
		out := EvaluateCardAccess(staleStrong, "sub-1", "sub-1", now, 5*time.Minute, record.ACRLevel2Optional, false, true)
		assert.Equal(t, CardGuardLoopStopped, out.Decision)
	})

	t.Run("nil session routes to fresh step-up and stops loop when signed_in_again=1", func(t *testing.T) {
		stepUp := EvaluateCardAccess(nil, "sub-1", "", now, 5*time.Minute, record.ACRLevel2Optional, false, false)
		assert.Equal(t, CardGuardStepUp, stepUp.Decision)
		assert.True(t, stepUp.RequireFreshAuth)

		stopped := EvaluateCardAccess(nil, "sub-1", "", now, 5*time.Minute, record.ACRLevel2Optional, false, true)
		assert.Equal(t, CardGuardLoopStopped, stopped.Decision)
		assert.True(t, stopped.RequireFreshAuth)
	})

	t.Run("subject mismatch with signed_in_again=false routes to fresh step-up", func(t *testing.T) {
		out := EvaluateCardAccess(freshStrong, "sub-1", "sub-other", now, 5*time.Minute, record.ACRLevel2Optional, false, false)
		assert.Equal(t, CardGuardStepUp, out.Decision)
		assert.True(t, out.RequireFreshAuth)
	})

	t.Run("maxAge=0 rejects empty ACR and adopts remembered_browser for step-up", func(t *testing.T) {
		emptyACR := &record.UserSession{
			AuthTime:    now.Add(-time.Hour),
			ACRLevel:    "",
			AuthMethods: "pwd otp",
		}
		outEmptyACR := EvaluateCardAccess(emptyACR, "sub-1", "sub-1", now, 0, record.ACRLevel2Optional, false, false)
		assert.Equal(t, CardGuardStepUp, outEmptyACR.Decision)
		assert.False(t, outEmptyACR.Freshness.Strong)
		assert.False(t, outEmptyACR.Freshness.Satisfied)

		oldRemembered := &record.UserSession{
			AuthTime:    now.Add(-time.Hour),
			ACRLevel:    record.ACRLevel2Optional,
			AuthMethods: "pwd remembered_browser",
		}
		outRemembered := EvaluateCardAccess(oldRemembered, "sub-1", "sub-1", now, 0, record.ACRLevel2Optional, false, false)
		assert.Equal(t, CardGuardStepUp, outRemembered.Decision)
		assert.False(t, outRemembered.RequireFreshAuth)
		assert.True(t, outRemembered.Freshness.RememberedBrowser)
		assert.True(t, outRemembered.Freshness.Recent)
	})

	t.Run("AppendSignedInAgain preserves existing flow query and refuses non-account paths", func(t *testing.T) {
		got, err := AppendSignedInAgain("/account/password?flow=abc")
		require.NoError(t, err)
		assert.Equal(t, "/account/password?flow=abc&signed_in_again=1", got)

		_, err = AppendSignedInAgain("https://evil.example/account/password")
		require.Error(t, err)
		_, err = AppendSignedInAgain("//evil.example/account/password")
		require.Error(t, err)
	})

	t.Run("StripSignedInAgain removes loop marker while keeping flow and refuses non-account paths", func(t *testing.T) {
		got, err := StripSignedInAgain("/account/profile?flow=abc&signed_in_again=1")
		require.NoError(t, err)
		assert.Equal(t, "/account/profile?flow=abc", got)

		got, err = StripSignedInAgain("/account/password?signed_in_again=1")
		require.NoError(t, err)
		assert.Equal(t, "/account/password", got)

		got, err = StripSignedInAgain("/account/profile?flow=abc")
		require.NoError(t, err)
		assert.Equal(t, "/account/profile?flow=abc", got)

		_, err = StripSignedInAgain("https://evil.example/account/profile?signed_in_again=1")
		require.Error(t, err)
		_, err = StripSignedInAgain("//evil.example/account/profile?signed_in_again=1")
		require.Error(t, err)
	})

	t.Run("FlowIDFromAccountPath extracts well-formed flow ID and ignores malformed or non-account paths", func(t *testing.T) {
		validFlowID, err := NewFlowID()
		require.NoError(t, err)

		assert.Equal(t, validFlowID, FlowIDFromAccountPath("/account/profile?flow="+validFlowID+"&signed_in_again=1"))
		assert.Empty(t, FlowIDFromAccountPath("/account/profile?signed_in_again=1"))
		assert.Empty(t, FlowIDFromAccountPath("/account/profile?flow=short-not-valid&signed_in_again=1"))
		assert.Empty(t, FlowIDFromAccountPath("https://evil.example/account/profile?flow="+validFlowID))
	})
}
