package adminsettingshandlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
)

type fakeSignInIdentifierAPI struct {
	calls []api.UpdateSettingsSignInIdentifierRequest
	token string
	err   error
}

func (f *fakeSignInIdentifierAPI) UpdateSettingsSignInIdentifier(
	_ context.Context,
	accessToken string,
	req *api.UpdateSettingsSignInIdentifierRequest,
) (*api.SettingsSignInIdentifierResponse, error) {
	f.token = accessToken
	if req != nil {
		f.calls = append(f.calls, *req)
	}
	if f.err != nil {
		return nil, f.err
	}
	return &api.SettingsSignInIdentifierResponse{
		SignInIdentifier: req.SignInIdentifier,
		EmailCollection:  req.EmailCollection,
	}, nil
}

func TestHandleSignInIdentifierPost(t *testing.T) {
	t.Run("splits body identifier ignoring query, invalidates cache once, flashes identifierSaved without savedSuccessfully, clears stale error and preserves sanitized ui_locales", func(t *testing.T) {
		store := newSettingsTestStore()
		seedReq := httptest.NewRequest(http.MethodGet, signInMethodsSettingsPath, nil)
		seedSess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		seedSess.SetFlash(signInMethodsSettingsPath, "identifierError", "stale error")
		seedRec := httptest.NewRecorder()
		require.NoError(t, store.Save(seedReq, seedRec, seedSess))

		apiClient := &fakeSignInIdentifierAPI{}
		cache := &invalidationRecorder{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)

		req := handlertest.Request(
			http.MethodPost,
			"/admin/settings/sign-in-identifier?identifier=email:required&ui_locales=pt-BR+bad_locale+de",
			handlertest.WithAccessToken(),
			handlertest.WithForm(url.Values{"identifier": {"username:optional"}}),
		)
		for _, c := range seedRec.Result().Cookies() {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()

		HandleSignInIdentifierPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL).ServeHTTP(rec, req)

		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, consoleBaseURL+signInMethodsSettingsPath+"?ui_locales=pt-BR+de#formSignInIdentifier", rec.Header().Get("Location"))
		assert.Equal(t, handlertest.AccessToken, apiClient.token)
		assert.Equal(t, []api.UpdateSettingsSignInIdentifierRequest{
			{SignInIdentifier: "username", EmailCollection: "optional"},
		}, apiClient.calls)
		assert.Equal(t, 1, cache.invalidations)

		cookies := rec.Result().Cookies()
		getHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, getHelper)
		handlertest.ExpectRender(getHelper, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html").Once()
		getReq := handlertest.Request(http.MethodGet, signInMethodsSettingsPath, handlertest.WithAccessToken())
		for _, c := range cookies {
			getReq.AddCookie(c)
		}
		firstRec := httptest.NewRecorder()
		HandleSignInMethodsGet(getHelper, store, &fakeSignInMethodsAPI{current: defaultSignInMethodsFixture()}).ServeHTTP(firstRec, getReq)

		bind := handlertest.Bind(t, getHelper)
		assert.Equal(t, true, bind["identifierSaved"])
		assert.Equal(t, false, bind["savedSuccessfully"], "saving Sign in with must not flash Sign-in methods savedSuccessfully")
		assert.Empty(t, bind["identifierError"], "successful save must clear stale identifierError")

		if updated := firstRec.Result().Cookies(); len(updated) > 0 {
			cookies = updated
		}
		secondHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, secondHelper)
		handlertest.ExpectRender(secondHelper, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html").Once()
		secondGet := handlertest.Request(http.MethodGet, signInMethodsSettingsPath, handlertest.WithAccessToken())
		for _, c := range cookies {
			secondGet.AddCookie(c)
		}
		HandleSignInMethodsGet(secondHelper, store, &fakeSignInMethodsAPI{current: defaultSignInMethodsFixture()}).ServeHTTP(httptest.NewRecorder(), secondGet)

		secondBind := handlertest.Bind(t, secondHelper)
		assert.Equal(t, false, secondBind["identifierSaved"], "identifierSaved flash must be consumed once")
		assert.Equal(t, false, secondBind["savedSuccessfully"])
	})

	for _, tc := range []struct {
		name   string
		status int
		code   string
		msg    string
	}{
		{
			name:   "400 refusal keeps cache and flashes identifierError consumed once",
			status: http.StatusBadRequest,
			code:   "VALIDATION_ERROR",
			msg:    "Choose a valid sign-in identifier option.",
		},
		{
			name:   "409 refusal keeps cache and flashes identifierError consumed once",
			status: http.StatusConflict,
			code:   "USERS_WITHOUT_USERNAME",
			msg:    "Some users do not have a username yet.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newSettingsTestStore()
			seedReq := httptest.NewRequest(http.MethodGet, signInMethodsSettingsPath, nil)
			seedSess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
			require.NoError(t, err)
			seedSess.SetFlash(signInMethodsSettingsPath, "identifierSaved", "true")
			seedRec := httptest.NewRecorder()
			require.NoError(t, store.Save(seedReq, seedRec, seedSess))

			apiClient := &fakeSignInIdentifierAPI{
				err: &apiclient.APIError{StatusCode: tc.status, Code: tc.code, Message: tc.msg},
			}
			cache := &invalidationRecorder{}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)

			postReq := handlertest.Request(
				http.MethodPost,
				"/admin/settings/sign-in-identifier",
				handlertest.WithAccessToken(),
				handlertest.WithForm(url.Values{"identifier": {"username:none"}}),
			)
			for _, c := range seedRec.Result().Cookies() {
				postReq.AddCookie(c)
			}
			postRec := httptest.NewRecorder()
			HandleSignInIdentifierPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL).ServeHTTP(postRec, postReq)

			require.Equal(t, http.StatusFound, postRec.Code)
			assert.Equal(t, consoleBaseURL+signInMethodsSettingsPath, postRec.Header().Get("Location"))
			assert.Zero(t, cache.invalidations, "refused save must not invalidate settings cache")

			cookies := postRec.Result().Cookies()
			firstHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, firstHelper)
			handlertest.ExpectRender(firstHelper, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html").Once()
			firstGet := handlertest.Request(http.MethodGet, signInMethodsSettingsPath, handlertest.WithAccessToken())
			for _, c := range cookies {
				firstGet.AddCookie(c)
			}
			firstRec := httptest.NewRecorder()
			HandleSignInMethodsGet(firstHelper, store, &fakeSignInMethodsAPI{current: defaultSignInMethodsFixture()}).ServeHTTP(firstRec, firstGet)

			firstBind := handlertest.Bind(t, firstHelper)
			assert.Equal(t, tc.msg, firstBind["identifierError"])
			assert.Equal(t, false, firstBind["identifierSaved"], "refusal must clear stale identifierSaved")
			assert.Equal(t, false, firstBind["savedSuccessfully"])

			if updated := firstRec.Result().Cookies(); len(updated) > 0 {
				cookies = updated
			}
			secondHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, secondHelper)
			handlertest.ExpectRender(secondHelper, "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html").Once()
			secondGet := handlertest.Request(http.MethodGet, signInMethodsSettingsPath, handlertest.WithAccessToken())
			for _, c := range cookies {
				secondGet.AddCookie(c)
			}
			HandleSignInMethodsGet(secondHelper, store, &fakeSignInMethodsAPI{current: defaultSignInMethodsFixture()}).ServeHTTP(httptest.NewRecorder(), secondGet)

			secondBind := handlertest.Bind(t, secondHelper)
			assert.Empty(t, secondBind["identifierError"], "identifierError flash must be consumed once")
			assert.Equal(t, false, secondBind["identifierSaved"])
			assert.Equal(t, false, secondBind["savedSuccessfully"])
		})
	}

	t.Run("step_up_required redirects to sign-in without invalidating cache or flashing", func(t *testing.T) {
		store := newSettingsTestStore()
		seedReq := httptest.NewRequest(http.MethodGet, signInMethodsSettingsPath, nil)
		seedSess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		seedRec := httptest.NewRecorder()
		require.NoError(t, store.Save(seedReq, seedRec, seedSess))
		sessionCookies := seedRec.Result().Cookies()

		apiClient := &fakeSignInIdentifierAPI{
			err: &apiclient.APIError{
				Code:       "INSUFFICIENT_USER_AUTHENTICATION",
				Message:    "Step up",
				StatusCode: http.StatusUnauthorized,
			},
		}
		cache := &invalidationRecorder{}
		preparer := &recordingStepUpPreparer{}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/no_menu_layout.html",
			"/verify.html", mock.Anything).Return(nil).Once()

		req := handlertest.Request(
			http.MethodPost,
			"/admin/settings/sign-in-identifier",
			jwtWithSubject("admin-sub-1"),
			handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test"}),
			handlertest.WithForm(url.Values{"identifier": {"username:optional"}}),
		)
		for _, c := range sessionCookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()

		HandleSignInIdentifierPost(httpHelper, store, apiClient, cache, preparer, consoleBaseURL).ServeHTTP(rec, req)

		assert.True(t, preparer.called)
		assert.Equal(t, consoleBaseURL+signInMethodsSettingsPath+"?signed_in_again=1", preparer.back)
		assert.Empty(t, rec.Header().Get("Location"))
		assert.Zero(t, cache.invalidations)

		checkReq := httptest.NewRequest(http.MethodGet, signInMethodsSettingsPath, nil)
		for _, c := range sessionCookies {
			checkReq.AddCookie(c)
		}
		sess, sessErr := store.Get(checkReq, builtin.AdminConsoleSessionName)
		require.NoError(t, sessErr)
		_, saved := sess.TakeFlash(signInMethodsSettingsPath, "savedSuccessfully")
		_, identifierSaved := sess.TakeFlash(signInMethodsSettingsPath, "identifierSaved")
		_, hasErr := sess.TakeFlash(signInMethodsSettingsPath, "identifierError")
		assert.False(t, saved, "step-up must not flash savedSuccessfully")
		assert.False(t, identifierSaved, "step-up must not flash identifierSaved")
		assert.False(t, hasErr, "step-up must not flash identifierError")
	})
}
