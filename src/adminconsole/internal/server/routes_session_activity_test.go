package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Make a normal session read due to extend the idle deadline without waiting on the clock.
type idleBackend struct {
	*sessiontest.MemoryBackend
}

func (b idleBackend) Load(ctx context.Context, id string) (*sessionstore.Record, error) {
	row, err := b.MemoryBackend.Load(ctx, id)
	if err == nil {
		row.LastAccessed = time.Now().Add(-2 * sessionstore.TouchThreshold)
	}
	return row, err
}

func TestRoutes_NoticeAndRejectedCallbackLeaveTheSessionAlone(t *testing.T) {
	for _, tc := range []struct {
		name, method, path    string
		status                int
		refreshDue, cancelled bool
	}{
		{name: "notice", method: http.MethodGet, path: "/auth/session-ended?return_to=%2Fadmin", status: http.StatusFound},
		{name: "wrong state", method: http.MethodPost, path: "/auth/callback", status: http.StatusBadRequest},
		{name: "wrong state when refresh is due", method: http.MethodPost, path: "/auth/callback", status: http.StatusBadRequest, refreshDue: true},
		{name: "cancelled after matching state", method: http.MethodPost, path: "/auth/callback", status: http.StatusBadRequest, cancelled: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			backend := sessiontest.NewMemoryBackend()
			store := newTestSessionStoreOver(idleBackend{backend})
			s, cookies := newSignedInConsoleServedBy(t, store, "openid authserver:manage", func(w http.ResponseWriter, r *http.Request) {
				t.Errorf("unexpected upstream request to %s", r.URL.Path)
				w.WriteHeader(http.StatusBadRequest)
			}, httptest.NewServer, nil, "")

			seed := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, cookie := range cookies {
				seed.AddCookie(cookie)
			}
			sess, err := store.GetFresh(seed, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			if tc.refreshDue {
				tokens := sess.Values[sessionkeys.JWT].(sessionkeys.StoredTokenResponse)
				tokens.RefreshToken = "refresh"
				sess.Values[sessionkeys.JWT] = tokens
				sess.Values[sessionkeys.JWTExpiresAt] = time.Now().Add(time.Second).Unix()
			}
			if tc.cancelled {
				sess.Values[sessionkeys.PageLanguage] = "pt-BR"
			}
			if tc.refreshDue || tc.cancelled {
				require.NoError(t, store.Save(seed, httptest.NewRecorder(), sess))
			}

			var body *bytes.Buffer
			if tc.method == http.MethodPost {
				start := serveWithCookies(s, http.MethodGet, "/admin/clients", nil, nil)
				require.Equal(t, http.StatusFound, start.Code)
				require.NotEmpty(t, start.Result().Cookies())
				cookies = append(cookies, start.Result().Cookies()...)
				body = bytes.NewBufferString("state=wrong&code=unused")
				if tc.cancelled {
					destination, locationErr := start.Result().Location()
					require.NoError(t, locationErr)
					state := destination.Query().Get("state")
					require.NotEmpty(t, state)
					body = bytes.NewBufferString(url.Values{"state": {state}, "error": {"access_denied"}}.Encode())
				}
			}
			before, err := backend.Load(t.Context(), sess.ID)
			require.NoError(t, err)
			rec := serveConsoleRequest(t, s, tc.method, tc.path, cookies, "application/x-www-form-urlencoded", body, nil)
			assert.Equal(t, tc.status, rec.Code)
			if !tc.cancelled {
				assert.Empty(t, rec.Result().Cookies())
			} else {
				assert.Contains(t, rec.Body.String(), `<html lang="pt-BR"`)
				// A matched handshake is spent even on cancellation.
				require.Len(t, rec.Result().Cookies(), 1)
				assert.Equal(t, cookies[1].Name, rec.Result().Cookies()[0].Name)
				assert.Negative(t, rec.Result().Cookies()[0].MaxAge)
			}
			after, err := backend.Load(t.Context(), sess.ID)
			require.NoError(t, err)
			assert.True(t, before.ExpiresAt.Equal(after.ExpiresAt), "idle expiry changed")
			assert.True(t, before.LastAccessed.Equal(after.LastAccessed), "session activity changed")
			assert.True(t, bytes.Equal(before.Data, after.Data), "stored session changed")
		})
	}
}
