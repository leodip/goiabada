package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/abilities"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"
)

type indexAuthStub struct{ authed bool }

func (s indexAuthStub) IsAuthenticated(oauthclient.JWTInfo) bool { return s.authed }

type indexPageAccessStub struct{ admin bool }

func (s indexPageAccessStub) CanOpenAdmin(abilities.Set) bool { return s.admin }

type indexProfileStub struct {
	profile *api.UserResponse
	err     error
	calls   int
}

func (s *indexProfileStub) GetAccountProfile(context.Context, string) (*api.UserResponse, error) {
	s.calls++
	return s.profile, s.err
}

func newIndexTestStore() *sessionstore.ServerSideStore {
	store, err := sessionstore.NewServerSideStore(
		sessiontest.NewMemoryBackend(),
		sessionkeys.JWT,
		false,
		sessionstore.BrowserSessionCookie,
		sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		},
		nil,
	)
	if err != nil {
		panic(err)
	}
	return store
}

func seedLaunchSession(t *testing.T, store *sessionstore.ServerSideStore, state, card, returnTo string) []*http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	sess.Values[sessionkeys.AccountLaunchState] = state
	sess.Values[sessionkeys.AccountLaunchCard] = card
	sess.Values[sessionkeys.AccountLaunchReturnTo] = returnTo
	require.NoError(t, store.Save(req, rec, sess))
	return rec.Result().Cookies()
}

func TestHandleIndexGet_AnonymousRendersIndexWithoutAccountLink(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/index.html").Once()

	rec := httptest.NewRecorder()
	req := handlertest.Request(http.MethodGet, "/")
	HandleIndexGet(indexAuthStub{authed: false}, httpHelper, newIndexTestStore(), indexPageAccessStub{}, nil, "https://auth.example.test").
		ServeHTTP(rec, req)

	assert.Equal(t, http.StatusOK, rec.Code)
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, "/admin", bind["AdminLink"])
	assert.NotContains(t, bind, "AccountLink")
	assert.Equal(t, false, bind["IsAuthenticated"])
}

func TestHandleIndexGet_SignedInNonAdminRoutesByAccountHubEnabled(t *testing.T) {
	t.Run("hub enabled redirects to authserver /account", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		req := handlertest.Request(http.MethodGet, "/",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
				IDToken:       &oauth.JWTToken{TokenBase64: "id"},
			}))
		req = req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{AccountHubEnabled: true}))

		rec := httptest.NewRecorder()
		HandleIndexGet(indexAuthStub{authed: true}, httpHelper, newIndexTestStore(), indexPageAccessStub{admin: false}, nil, "https://auth.example.test").
			ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://auth.example.test/account", rec.Header().Get("Location"))
	})

	t.Run("hub disabled redirects to /unauthorized", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		req := handlertest.Request(http.MethodGet, "/",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
				IDToken:       &oauth.JWTToken{TokenBase64: "id"},
			}))
		req = req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{AccountHubEnabled: false}))

		rec := httptest.NewRecorder()
		HandleIndexGet(indexAuthStub{authed: true}, httpHelper, newIndexTestStore(), indexPageAccessStub{admin: false}, nil, "https://auth.example.test").
			ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/unauthorized", rec.Header().Get("Location"))
	})
}

func TestHandleIndexGet_LaunchReturnFlows(t *testing.T) {
	t.Run("profile done refreshes page language and redirects to saved return path", func(t *testing.T) {
		store := newIndexTestStore()
		cookies := seedLaunchSession(t, store, "nonce-123", "profile", "/admin/users/7/email")
		profiles := &indexProfileStub{profile: &api.UserResponse{PageLanguage: "pt-BR"}}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		req := handlertest.Request(http.MethodGet, "/?status=done&state=nonce-123",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
				IDToken:       &oauth.JWTToken{TokenBase64: "id"},
			}))
		for _, c := range cookies {
			req.AddCookie(c)
		}

		rec := httptest.NewRecorder()
		HandleIndexGet(indexAuthStub{authed: true}, httpHelper, store, indexPageAccessStub{admin: true}, profiles, "https://auth.example.test").
			ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/admin/users/7/email", rec.Header().Get("Location"))
		assert.Equal(t, 1, profiles.calls)

		checkReq := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, c := range rec.Result().Cookies() {
			checkReq.AddCookie(c)
		}
		if len(checkReq.Cookies()) == 0 {
			for _, c := range cookies {
				checkReq.AddCookie(c)
			}
		}
		sess, err := store.Get(checkReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		assert.Equal(t, "pt-BR", sess.Values[sessionkeys.PageLanguage])
		assert.Nil(t, sess.Values[sessionkeys.AccountLaunchState])
		assert.Nil(t, sess.Values[sessionkeys.AccountLaunchCard])
		assert.Nil(t, sess.Values[sessionkeys.AccountLaunchReturnTo])
	})

	t.Run("profile done still redirects if GetAccountProfile fails", func(t *testing.T) {
		store := newIndexTestStore()
		cookies := seedLaunchSession(t, store, "nonce-err", "profile", "/admin/clients")
		profiles := &indexProfileStub{err: errors.New("boom")}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		req := handlertest.Request(http.MethodGet, "/?status=done&state=nonce-err",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
				IDToken:       &oauth.JWTToken{TokenBase64: "id"},
			}))
		for _, c := range cookies {
			req.AddCookie(c)
		}

		rec := httptest.NewRecorder()
		HandleIndexGet(indexAuthStub{authed: true}, httpHelper, store, indexPageAccessStub{admin: true}, profiles, "https://auth.example.test").
			ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/admin/clients", rec.Header().Get("Location"))
		assert.Equal(t, 1, profiles.calls)
	})

	t.Run("cancelled profile skips GetAccountProfile and defaults empty return path to /admin", func(t *testing.T) {
		store := newIndexTestStore()
		cookies := seedLaunchSession(t, store, "nonce-cancel", "profile", "")
		profiles := &indexProfileStub{profile: &api.UserResponse{PageLanguage: "de"}}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		req := handlertest.Request(http.MethodGet, "/?status=cancelled&state=nonce-cancel",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
				IDToken:       &oauth.JWTToken{TokenBase64: "id"},
			}))
		for _, c := range cookies {
			req.AddCookie(c)
		}

		rec := httptest.NewRecorder()
		HandleIndexGet(indexAuthStub{authed: true}, httpHelper, store, indexPageAccessStub{admin: true}, profiles, "https://auth.example.test").
			ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "/admin", rec.Header().Get("Location"))
		assert.Equal(t, 0, profiles.calls)
	})

	t.Run("deleted clears session and redirects to authserver /account/deleted even when tokens were already cleared", func(t *testing.T) {
		store := newIndexTestStore()
		cookies := seedLaunchSession(t, store, "nonce-del", "delete", "/admin")

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		// Unauthenticated request (as after a refused token refresh cleared tokens), still carrying
		// the session cookie with the matching launch state.
		req := handlertest.Request(http.MethodGet, "/?status=deleted&state=nonce-del")
		for _, c := range cookies {
			req.AddCookie(c)
		}

		rec := httptest.NewRecorder()
		HandleIndexGet(indexAuthStub{authed: false}, httpHelper, store, indexPageAccessStub{admin: false}, nil, "https://auth.example.test").
			ServeHTTP(rec, req)

		assert.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, "https://auth.example.test/account/deleted", rec.Header().Get("Location"))

		var cleared bool
		for _, c := range rec.Result().Cookies() {
			if c.MaxAge < 0 {
				cleared = true
			}
		}
		assert.True(t, cleared, "console session cookie must be cleared on status=deleted")
	})

	t.Run("mismatched state ignores launch params and renders normal home", func(t *testing.T) {
		store := newIndexTestStore()
		cookies := seedLaunchSession(t, store, "expected-state", "delete", "/admin")

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/index.html").Once()

		req := handlertest.Request(http.MethodGet, "/?status=deleted&state=wrong-state",
			handlertest.WithJWTInfo(oauthclient.JWTInfo{
				TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
				IDToken:       &oauth.JWTToken{TokenBase64: "id"},
			}))
		for _, c := range cookies {
			req.AddCookie(c)
		}

		rec := httptest.NewRecorder()
		HandleIndexGet(indexAuthStub{authed: true}, httpHelper, store, indexPageAccessStub{admin: true}, nil, "https://auth.example.test").
			ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("done while signed in without admin clears launch keys and redirects away from launchReturnTo", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			hubEnabled bool
			wantDest   string
		}{
			{"hub enabled redirects to Account Hub", true, "https://auth.example.test/account"},
			{"hub disabled redirects to /unauthorized", false, "/unauthorized"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := newIndexTestStore()
				cookies := seedLaunchSession(t, store, "nonce-nonadmin", "profile", "/admin/users/7/email")
				profiles := &indexProfileStub{profile: &api.UserResponse{PageLanguage: "pt-BR"}}

				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)

				req := handlertest.Request(http.MethodGet, "/?status=done&state=nonce-nonadmin",
					handlertest.WithJWTInfo(oauthclient.JWTInfo{
						TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
						IDToken:       &oauth.JWTToken{TokenBase64: "id"},
					}))
				req = req.WithContext(reqctx.WithSettings(req.Context(), &api.PublicSettingsResponse{AccountHubEnabled: tc.hubEnabled}))
				for _, c := range cookies {
					req.AddCookie(c)
				}

				rec := httptest.NewRecorder()
				HandleIndexGet(indexAuthStub{authed: true}, httpHelper, store, indexPageAccessStub{admin: false}, profiles, "https://auth.example.test").
					ServeHTTP(rec, req)

				assert.Equal(t, http.StatusFound, rec.Code)
				assert.Equal(t, tc.wantDest, rec.Header().Get("Location"))
				assert.Zero(t, profiles.calls)

				checkReq := httptest.NewRequest(http.MethodGet, "/", nil)
				for _, c := range rec.Result().Cookies() {
					checkReq.AddCookie(c)
				}
				if len(checkReq.Cookies()) == 0 {
					for _, c := range cookies {
						checkReq.AddCookie(c)
					}
				}
				sess, err := store.Get(checkReq, builtin.AdminConsoleSessionName)
				require.NoError(t, err)
				assert.Nil(t, sess.Values[sessionkeys.AccountLaunchState])
				assert.Nil(t, sess.Values[sessionkeys.AccountLaunchCard])
				assert.Nil(t, sess.Values[sessionkeys.AccountLaunchReturnTo])
			})
		}
	})

	t.Run("done while signed out clears launch keys and renders anonymous index", func(t *testing.T) {
		store := newIndexTestStore()
		cookies := seedLaunchSession(t, store, "nonce-signedout", "profile", "/admin/users/7/email")
		profiles := &indexProfileStub{profile: &api.UserResponse{PageLanguage: "pt-BR"}}

		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/index.html").Once()

		req := handlertest.Request(http.MethodGet, "/?status=done&state=nonce-signedout")
		for _, c := range cookies {
			req.AddCookie(c)
		}

		rec := httptest.NewRecorder()
		HandleIndexGet(indexAuthStub{authed: false}, httpHelper, store, indexPageAccessStub{admin: false}, profiles, "https://auth.example.test").
			ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Zero(t, profiles.calls)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, false, bind["IsAuthenticated"])
		assert.Equal(t, "/admin", bind["AdminLink"])

		checkReq := httptest.NewRequest(http.MethodGet, "/", nil)
		for _, c := range rec.Result().Cookies() {
			checkReq.AddCookie(c)
		}
		if len(checkReq.Cookies()) == 0 {
			for _, c := range cookies {
				checkReq.AddCookie(c)
			}
		}
		sess, err := store.Get(checkReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		assert.Nil(t, sess.Values[sessionkeys.AccountLaunchState])
		assert.Nil(t, sess.Values[sessionkeys.AccountLaunchCard])
		assert.Nil(t, sess.Values[sessionkeys.AccountLaunchReturnTo])
	})
}
