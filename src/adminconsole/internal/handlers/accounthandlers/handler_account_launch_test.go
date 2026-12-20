package accounthandlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/oauth"
)

const authServerBaseURL = "https://auth.example.test"

func launchRequest(card, returnTo string, withIDToken bool) *http.Request {
	opts := []handlertest.Option{
		handlertest.WithPathValue("card", card),
	}
	if returnTo != "" {
		opts = append(opts, handlertest.WithForm(url.Values{"return_to": {returnTo}}))
	}
	if withIDToken {
		opts = append(opts, handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{
				AccessToken: handlertest.AccessToken,
				IDToken:     "raw.signed.id.token",
			},
			IDToken: &oauth.JWTToken{TokenBase64: "raw.signed.id.token"},
		}))
	}
	return handlertest.Request(http.MethodPost, "/auth/account/"+card, opts...)
}

func TestHandleAccountLaunchPost_AcceptsAll13CanonicalCardsAndSavesState(t *testing.T) {
	cards := []string{
		"password", "email", "otp", "recovery-codes", "data", "delete",
		"sessions", "applications", "profile", "picture", "phone", "address", "legal-documents",
	}
	for _, card := range cards {
		t.Run(card, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper,
				"/layouts/no_menu_layout.html", "/account_launch_form_post.html").Once()

			store := newFlashTestStore()
			req := launchRequest(card, "/admin/users/7/authentication", true)
			req = req.WithContext(i18n.WithLocale(req.Context(), true, "pt-BR"))

			rec := httptest.NewRecorder()
			HandleAccountLaunchPost(httpHelper, store, consoleBaseURL, authServerBaseURL).ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code)
			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, authServerBaseURL+"/account/launch/"+card, bind["endpoint"])

			params, ok := bind["params"].(map[string]string)
			require.True(t, ok)
			assert.Equal(t, builtin.AdminConsoleClientIdentifier, params["client_id"])
			assert.Equal(t, "raw.signed.id.token", params["id_token_hint"])
			assert.Equal(t, consoleBaseURL, params["return_to"])
			assert.Equal(t, "pt-BR", params["ui_locales"])
			require.NotEmpty(t, params["state"])

			// Reload the session through the cookie set on rec to confirm persistence.
			followReq := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, c := range rec.Result().Cookies() {
				followReq.AddCookie(c)
			}
			sess, err := store.Get(followReq, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			assert.Equal(t, params["state"], sess.Values[sessionkeys.AccountLaunchState])
			assert.Equal(t, card, sess.Values[sessionkeys.AccountLaunchCard])
			assert.Equal(t, "/admin/users/7/authentication", sess.Values[sessionkeys.AccountLaunchReturnTo])
		})
	}
}

func TestHandleAccountLaunchPost_SanitizesUnsafeReturnToToAdmin(t *testing.T) {
	for _, raw := range []string{"", "https://evil.example/steal", "//evil.example", "/auth/logout", "/unauthorized"} {
		t.Run("return_to="+raw, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper,
				"/layouts/no_menu_layout.html", "/account_launch_form_post.html").Once()

			store := newFlashTestStore()
			rec := httptest.NewRecorder()
			HandleAccountLaunchPost(httpHelper, store, consoleBaseURL, authServerBaseURL).ServeHTTP(rec, launchRequest("profile", raw, true))

			followReq := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, c := range rec.Result().Cookies() {
				followReq.AddCookie(c)
			}
			sess, err := store.Get(followReq, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			assert.Equal(t, "/admin", sess.Values[sessionkeys.AccountLaunchReturnTo])
		})
	}
}

func TestHandleAccountLaunchPost_RejectsUnknownCardSlugWith404(t *testing.T) {
	for _, slug := range []string{"", "launch", "deleted", "register", "unknown"} {
		t.Run("slug="+slug, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			httpHelper.On("NotFound", mock.Anything, mock.Anything).Return().Once()

			store := newFlashTestStore()
			rec := httptest.NewRecorder()
			HandleAccountLaunchPost(httpHelper, store, consoleBaseURL, authServerBaseURL).ServeHTTP(rec, launchRequest(slug, "/admin", true))

			httpHelper.AssertExpectations(t)
			assert.Empty(t, rec.Result().Cookies(), "unknown card must not write session state")
		})
	}
}

func TestHandleAccountLaunchPost_RequiresVerifiedIDToken(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).Return().Once()

	store := newFlashTestStore()
	rec := httptest.NewRecorder()
	HandleAccountLaunchPost(httpHelper, store, consoleBaseURL, authServerBaseURL).ServeHTTP(rec, launchRequest("profile", "/admin", false))

	httpHelper.AssertExpectations(t)
	assert.Empty(t, rec.Result().Cookies(), "missing ID token must not write session state")
}
