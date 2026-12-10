package main

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
)

type maxLifetimeCapturingBackend struct {
	*sessiontest.MemoryBackend
	gotMaxLifetime   time.Duration
	gotMaxLifetimeOK bool
}

func (b *maxLifetimeCapturingBackend) Create(ctx context.Context, id string, data []byte, authenticated bool) (time.Time, error) {
	b.gotMaxLifetime, b.gotMaxLifetimeOK = sessionstore.MaxLifetimeFrom(ctx)
	return b.MemoryBackend.Create(ctx, id, data, authenticated)
}

// The auth server's half of #266's split, pinned where this binary chooses it: the store's own
// tests pin what each lifetime writes, and nothing but this pins which one main passes. Crossed,
// administrators would gain a handle left on disk, or the deployment's Keep users signed in setting
// would decide nothing, or the session's maximum-lifetime rule would never be consulted, with every
// store test still passing (#431, #743, #1107 decision 9).
func TestNewSessionStore_ASignedInCookieFollowsTheRowsExpiryWhileTheRuleKeepsItSignedIn(t *testing.T) {
	for _, secure := range []bool{false, true} {
		for _, keep := range []bool{true, false} {
			name := map[bool]string{false: "http", true: "https"}[secure] + "/" +
				map[bool]string{true: "kept signed in", false: "not kept"}[keep]
			t.Run(name, func(t *testing.T) {
				var asked map[string]any
				keepSignedIn := func(_ context.Context, values map[string]any) (bool, error) {
					asked = values
					return keep, nil
				}
				var askedMax map[string]any
				maxLifetime := func(_ context.Context, values map[string]any) (time.Duration, error) {
					askedMax = values
					return 30 * 24 * time.Hour, nil
				}
				backend := &maxLifetimeCapturingBackend{MemoryBackend: sessiontest.NewMemoryBackend()}
				store, err := newSessionStore(backend, keepSignedIn, maxLifetime, secure, sessionstore.KeyPair{
					AuthenticationKey: []byte("12345678901234567890123456789012"),
					EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
				}, nil)
				require.NoError(t, err)

				req := httptest.NewRequest("GET", "/", nil)
				w := httptest.NewRecorder()
				session, err := store.Get(req, sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				session.Values[sessionkeys.SessionIdentifier] = "a-user-session"
				require.NoError(t, store.Save(req, w, session))

				assert.Equal(t, "a-user-session", asked[sessionkeys.SessionIdentifier],
					"the rule is asked about the session being written")
				assert.Equal(t, "a-user-session", askedMax[sessionkeys.SessionIdentifier],
					"the maximum-lifetime rule is asked about the session being written")
				assert.True(t, backend.gotMaxLifetimeOK, "the maximum lifetime reaches the backend")
				assert.Equal(t, 30*24*time.Hour, backend.gotMaxLifetime)
				setCookie := w.Result().Header.Values("Set-Cookie")
				require.Len(t, setCookie, 1)
				cookie := w.Result().Cookies()[0]
				if keep {
					assert.Contains(t, setCookie[0], "Max-Age=",
						"the cookie carries an expiry, so single sign-on survives a browser restart: %s", setCookie[0])
					// sessiontest's rows expire an hour from each write, and the cookie follows the row.
					// Both sessiontest.MemoryBackend and ServerSideStore read time.Now().UTC(), stripping
					// Go's monotonic clock, and neither unexported clock is injectable from main; allow a
					// one-minute wall-clock tolerance (#872 / decision 6 rule 3).
					assert.InDelta(t, 3600, cookie.MaxAge, 60)
				} else {
					assert.NotContains(t, setCookie[0], "Max-Age", "the cookie ends with the browser")
					assert.NotContains(t, setCookie[0], "Expires")
				}
				assert.Equal(t, secure, cookie.Secure)
				assert.Equal(t, secure, strings.HasPrefix(cookie.Name, "__Host-"))
			})
		}
	}
}
