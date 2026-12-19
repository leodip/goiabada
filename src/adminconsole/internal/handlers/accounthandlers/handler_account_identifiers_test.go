package accounthandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

type recordingAccountUsernameAPI struct {
	sent  []*api.ChangeUsernameRequest
	token string
	err   error
}

func (a *recordingAccountUsernameAPI) ChangeAccountUsername(
	_ context.Context,
	accessToken string,
	req *api.ChangeUsernameRequest,
) error {
	a.token = accessToken
	a.sent = append(a.sent, req)
	return a.err
}

type recordingAccountEmailRemovalAPI struct {
	sent  []*api.RemoveEmailRequest
	token string
	err   error
}

func (a *recordingAccountEmailRemovalAPI) RemoveAccountEmail(
	_ context.Context,
	accessToken string,
	req *api.RemoveEmailRequest,
) error {
	a.token = accessToken
	a.sent = append(a.sent, req)
	return a.err
}

func TestHandleAccountIdentifiersPost(t *testing.T) {
	t.Run("HandleUsernamePost trims body username, distinguishes empty from omitted, forwards verbatim body password, and flashes on accept", func(t *testing.T) {
		const rawPassword = "  My P4ss word  "

		for _, tc := range []struct {
			name         string
			form         url.Values
			wantUsername *string
			wantPassword string
		}{
			{
				name:         "trimmed username and verbatim password ignore query parameters",
				form:         url.Values{"username": {"  Ana23  "}, "currentPassword": {rawPassword}},
				wantUsername: func() *string { s := "Ana23"; return &s }(),
				wantPassword: rawPassword,
			},
			{
				name:         "submitted empty username sends pointer to empty string",
				form:         url.Values{"username": {"   "}, "currentPassword": {rawPassword}},
				wantUsername: func() *string { s := ""; return &s }(),
				wantPassword: rawPassword,
			},
			{
				name:         "omitted username and password ignore query parameters",
				form:         url.Values{},
				wantUsername: nil,
				wantPassword: "",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := newFlashTestStore()
				jar := seedAccountSession(t, store, nil)
				apiClient := &recordingAccountUsernameAPI{}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)

				req := jar.send(handlertest.Request(
					http.MethodPost,
					"/account/username?username=FromQuery&currentPassword=QueryPassword",
					handlertest.WithAccessToken(),
					handlertest.WithForm(tc.form),
				))
				rr := httptest.NewRecorder()

				HandleUsernamePost(httpHelper, store, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)
				jar.keep(rr)

				require.Equal(t, http.StatusFound, rr.Code)
				assert.Equal(t, consoleBaseURL+"/account/profile#formAccountUsername", rr.Header().Get("Location"))
				require.Len(t, apiClient.sent, 1)
				assert.Equal(t, handlertest.AccessToken, apiClient.token)
				if tc.wantUsername == nil {
					assert.Nil(t, apiClient.sent[0].Username)
				} else {
					require.NotNil(t, apiClient.sent[0].Username)
					assert.Equal(t, *tc.wantUsername, *apiClient.sent[0].Username)
				}
				assert.Equal(t, tc.wantPassword, apiClient.sent[0].CurrentPassword)

				getHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, getHelper)
				handlertest.ExpectRender(getHelper, "/layouts/menu_layout.html", "/account_profile.html").Once()
				getReq := jar.send(handlertest.Request(http.MethodGet, "/account/profile", handlertest.WithAccessToken()))
				getRR := httptest.NewRecorder()
				HandleProfileGet(getHelper, store, &accountProfileRecorder{}).ServeHTTP(getRR, getReq)
				jar.keep(getRR)

				bind := handlertest.Bind(t, getHelper)
				assert.Equal(t, true, bind["usernameSaved"])
				assert.Equal(t, false, bind["savedSuccessfully"], "saving username must not flash profile savedSuccessfully")
				assert.Empty(t, bind["identifierError"])

				secondHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, secondHelper)
				handlertest.ExpectRender(secondHelper, "/layouts/menu_layout.html", "/account_profile.html").Once()
				secondGet := jar.send(handlertest.Request(http.MethodGet, "/account/profile", handlertest.WithAccessToken()))
				HandleProfileGet(secondHelper, store, &accountProfileRecorder{}).ServeHTTP(httptest.NewRecorder(), secondGet)

				secondBind := handlertest.Bind(t, secondHelper)
				assert.Equal(t, false, secondBind["usernameSaved"], "usernameSaved flash must be consumed once")
				assert.Equal(t, false, secondBind["savedSuccessfully"])
			})
		}
	})

	t.Run("HandleUsernamePost flashes identifierError on refusal and clears stale usernameSaved without savedSuccessfully", func(t *testing.T) {
		store := newFlashTestStore()
		jar := seedAccountSession(t, store, nil)
		seedReq := jar.send(httptest.NewRequest(http.MethodGet, "/account/profile", nil))
		seedSess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		seedSess.SetFlash("/account/profile", "usernameSaved", "true")
		seedRR := httptest.NewRecorder()
		require.NoError(t, store.Save(seedReq, seedRR, seedSess))
		jar.keep(seedRR)
		apiClient := &recordingAccountUsernameAPI{
			err: &apiclient.APIError{
				StatusCode: http.StatusConflict,
				Code:       "USERNAME_ALREADY_EXISTS",
				Message:    "That username is already in use.",
			},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		req := jar.send(handlertest.Request(
			http.MethodPost,
			"/account/username",
			handlertest.WithAccessToken(),
			handlertest.WithForm(url.Values{"username": {"Ana23"}, "currentPassword": {accountEmailFormPassword}}),
		))
		rr := httptest.NewRecorder()

		HandleUsernamePost(httpHelper, store, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)
		jar.keep(rr)

		require.Equal(t, http.StatusFound, rr.Code)
		assert.Equal(t, consoleBaseURL+"/account/profile", rr.Header().Get("Location"))

		sess := readAccountSession(t, store, jar)
		errMsg, hasErr := sess.TakeFlash("/account/profile", "identifierError")
		_, usernameSaved := sess.TakeFlash("/account/profile", "usernameSaved")
		_, saved := sess.TakeFlash("/account/profile", "savedSuccessfully")
		assert.True(t, hasErr)
		assert.Equal(t, "That username is already in use.", errMsg)
		assert.False(t, usernameSaved, "refusal must clear stale usernameSaved")
		assert.False(t, saved)
	})

	t.Run("HandleEmailRemovePost forwards verbatim body password while ignoring query currentPassword", func(t *testing.T) {
		const rawPassword = "  My P4ss word  "

		for _, tc := range []struct {
			name         string
			form         url.Values
			wantPassword string
		}{
			{
				name:         "body password preserved verbatim",
				form:         url.Values{"currentPassword": {rawPassword}},
				wantPassword: rawPassword,
			},
			{
				name:         "query password ignored when body omits it",
				form:         url.Values{},
				wantPassword: "",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := newFlashTestStore()
				jar := seedAccountSession(t, store, nil)
				apiClient := &recordingAccountEmailRemovalAPI{}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)

				req := jar.send(handlertest.Request(
					http.MethodPost,
					"/account/email-remove?currentPassword=QueryPassword",
					handlertest.WithAccessToken(),
					handlertest.WithForm(tc.form),
				))
				rr := httptest.NewRecorder()

				HandleEmailRemovePost(httpHelper, store, apiClient, &signInRecorder{}, consoleBaseURL).ServeHTTP(rr, req)
				jar.keep(rr)

				require.Equal(t, http.StatusFound, rr.Code)
				assert.Equal(t, consoleBaseURL+"/account/email", rr.Header().Get("Location"))
				require.Len(t, apiClient.sent, 1)
				assert.Equal(t, handlertest.AccessToken, apiClient.token)
				assert.Equal(t, tc.wantPassword, apiClient.sent[0].CurrentPassword)
			})
		}
	})

	t.Run("step_up_required redirects to profile and email without flashing", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			postPath   string
			returnPath string
			invoke     func(httpHelper HTTPHelper, store *sessionstore.ServerSideStore, signIn *signInRecorder) http.HandlerFunc
		}{
			{
				name:       "HandleUsernamePost",
				postPath:   "/account/username",
				returnPath: "/account/profile",
				invoke: func(httpHelper HTTPHelper, store *sessionstore.ServerSideStore, signIn *signInRecorder) http.HandlerFunc {
					return HandleUsernamePost(httpHelper, store, &recordingAccountUsernameAPI{err: stepUpRefusal}, signIn, consoleBaseURL)
				},
			},
			{
				name:       "HandleEmailRemovePost",
				postPath:   "/account/email-remove",
				returnPath: "/account/email",
				invoke: func(httpHelper HTTPHelper, store *sessionstore.ServerSideStore, signIn *signInRecorder) http.HandlerFunc {
					return HandleEmailRemovePost(httpHelper, store, &recordingAccountEmailRemovalAPI{err: stepUpRefusal}, signIn, consoleBaseURL)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := newFlashTestStore()
				jar := seedAccountSession(t, store, nil)
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, "/layouts/no_menu_layout.html", "/verify.html").Once()
				signIn := &signInRecorder{}

				req := jar.send(handlertest.Request(
					http.MethodPost,
					tc.postPath,
					handlertest.WithJWTInfo(oauthclient.JWTInfo{
						TokenResponse: oauth.TokenResponse{AccessToken: handlertest.AccessToken},
						IDToken:       &oauth.JWTToken{Claims: jwt.MapClaims{"sub": "user-sub-ident-1"}},
					}),
					handlertest.WithSettings(publicSettings(true)),
					handlertest.WithForm(url.Values{"username": {"Ana23"}, "currentPassword": {accountEmailFormPassword}}),
				))
				rr := httptest.NewRecorder()

				tc.invoke(httpHelper, store, signIn).ServeHTTP(rr, req)

				require.Equal(t, 1, signIn.calls)
				assert.Equal(t, consoleBaseURL+tc.returnPath+"?signed_in_again=1", signIn.redirectBack)
				assert.Equal(t, oauthclient.SignInOptions{
					Prompt:          "login",
					ACRValues:       "urn:goiabada:level2_optional",
					ExpectedSubject: "user-sub-ident-1",
				}, signIn.options)
				assert.Empty(t, rr.Header().Get("Location"))

				sess := readAccountSession(t, store, jar)
				_, saved := sess.TakeFlash(tc.returnPath, "savedSuccessfully")
				_, usernameSaved := sess.TakeFlash(tc.returnPath, "usernameSaved")
				_, hasErr := sess.TakeFlash(tc.returnPath, "identifierError")
				assert.False(t, saved, "step-up must not flash savedSuccessfully")
				assert.False(t, usernameSaved, "step-up must not flash usernameSaved")
				assert.False(t, hasErr, "step-up must not flash identifierError")
			})
		}
	})
}
