package adminsettingshandlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	handlersmocks "github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
)

type fakeRememberBrowserAPI struct {
	current  api.SettingsRememberBrowserResponse
	getErr   error
	putErr   error
	getCalls int
	putCalls []api.UpdateSettingsRememberBrowserRequest
	onGet    func(call int) (*api.SettingsRememberBrowserResponse, error)
}

func (f *fakeRememberBrowserAPI) GetSettingsRememberBrowser(_ context.Context, _ string) (*api.SettingsRememberBrowserResponse, error) {
	f.getCalls++
	if f.onGet != nil {
		return f.onGet(f.getCalls)
	}
	if f.getErr != nil {
		return nil, f.getErr
	}
	cp := f.current
	return &cp, nil
}

func (f *fakeRememberBrowserAPI) UpdateSettingsRememberBrowser(_ context.Context, _ string, req *api.UpdateSettingsRememberBrowserRequest) (*api.SettingsRememberBrowserResponse, error) {
	if req != nil {
		f.putCalls = append(f.putCalls, *req)
	}
	if f.putErr != nil {
		return nil, f.putErr
	}
	if req != nil && req.Enabled != nil {
		f.current.Enabled = *req.Enabled
	}
	if req != nil && req.LifetimeDays != nil {
		f.current.LifetimeDays = *req.LifetimeDays
	}
	if req != nil && req.AdminVerification != nil {
		f.current.AdminVerification = *req.AdminVerification
	}
	cp := f.current
	return &cp, nil
}

type failingSaveStore struct {
	sessionstore.Store
	failSave bool
	saveErr  error
}

func (s *failingSaveStore) Save(r *http.Request, w http.ResponseWriter, sess *sessionstore.Session) error {
	if s.failSave {
		return s.saveErr
	}
	return s.Store.Save(r, w, sess)
}

type recordingStepUpPreparer struct {
	called bool
	back   string
}

func (p *recordingStepUpPreparer) PrepareSignIn(
	_ context.Context,
	_ string,
	_ string,
	redirectBack string,
	_ oauthclient.SignInOptions,
) (oauthclient.PreparedSignIn, error) {
	p.called = true
	p.back = redirectBack
	return oauthclient.PreparedSignIn{
		AuthorizeURL:    "https://auth.example.test/auth/authorize?prompt=login",
		HandshakeCookie: &http.Cookie{Name: "handshake", Value: "sealed", Path: "/"},
	}, nil
}

func jwtWithSubject(sub string) handlertest.Option {
	return handlertest.WithJWTInfo(oauthclient.JWTInfo{
		TokenResponse: oauth.TokenResponse{
			AccessToken: handlertest.AccessToken,
			Scope:       "openid authserver:manage-settings",
		},
		IDToken: &oauth.JWTToken{
			Claims: jwt.MapClaims{"sub": sub},
		},
	})
}

func readSessionDrafts(t *testing.T, store sessionstore.Store, cookies []*http.Cookie) []rememberBrowserDraft {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, rememberBrowserSettingsPath, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	raw, ok := sess.Values[sessionkeys.RememberBrowserSettingsDrafts].(string)
	if !ok || raw == "" {
		return nil
	}
	var drafts []rememberBrowserDraft
	require.NoError(t, json.Unmarshal([]byte(raw), &drafts))
	return drafts
}

func readFlash(t *testing.T, store sessionstore.Store, cookies []*http.Cookie, key string) bool {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, rememberBrowserSettingsPath, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	sess, err := store.Get(req, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	_, found := sess.TakeFlash(rememberBrowserSettingsPath, key)
	return found
}

func TestHandleRememberBrowserGet_LoadsSettingsAndFlashes(t *testing.T) {
	store := newSettingsTestStore()
	apiClient := &fakeRememberBrowserAPI{
		current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
	}

	// Seed draftExpired flash on session.
	seedReq := httptest.NewRequest(http.MethodGet, rememberBrowserSettingsPath, nil)
	seedRec := httptest.NewRecorder()
	sess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
	require.NoError(t, err)
	sess.SetFlash(rememberBrowserSettingsPath, "draftExpired", "true")
	require.NoError(t, store.Save(seedReq, seedRec, sess))
	cookies := seedRec.Result().Cookies()

	httpHelper := handlersmocks.NewHTTPHelper(t)
	var rendered map[string]interface{}
	httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
		"/admin_settings_remember_browser.html", mock.Anything).
		Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
		Return(nil).Once()

	req := handlertest.Request(http.MethodGet, rememberBrowserSettingsPath, jwtWithSubject("admin-sub-1"))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	HandleRememberBrowserGet(httpHelper, store, apiClient).ServeHTTP(rec, req)

	require.NotNil(t, rendered)
	settings := rendered["settings"].(SettingsRememberBrowser)
	assert.Equal(t, "true", settings.Enabled)
	assert.Equal(t, "30", settings.LifetimeDays)
	assert.True(t, settings.EnabledBool)
	assert.Equal(t, 30, settings.LifetimeDaysInt)
	assert.Equal(t, true, rendered["draftExpired"])
	assert.Equal(t, false, rendered["savedSuccessfully"])
}

func TestHandleRememberBrowserPost_ValidationAndBodyOnlyParsing(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		target         string
		body           string
		wantErrorField string
		wantErrorText  string
		wantEnabled    string
		wantDays       string
	}{
		{
			name:           "unknown verification policy refused before shortening review",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=true&lifetimeDays=7&adminVerification=bogus",
			wantErrorField: "adminVerification",
			wantErrorText:  "Choose a valid administrator verification policy.",
			wantEnabled:    "true",
			wantDays:       "7",
		},
		{
			name:           "duplicate verification policy refused before disabling review",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=false&lifetimeDays=30&adminVerification=trust&adminVerification=entry",
			wantErrorField: "adminVerification",
			wantErrorText:  "Choose a valid administrator verification policy.",
			wantEnabled:    "false",
			wantDays:       "30",
		},
		{
			name:           "missing enabled preserves valid lifetime",
			target:         rememberBrowserSettingsPath,
			body:           "lifetimeDays=45",
			wantErrorField: "rememberBrowserEnabled",
			wantErrorText:  "Choose whether to allow remembering a browser.",
			wantEnabled:    "",
			wantDays:       "45",
		},
		{
			name:           "malformed enabled preserves valid lifetime",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=maybe&lifetimeDays=45",
			wantErrorField: "rememberBrowserEnabled",
			wantErrorText:  "Choose whether to allow remembering a browser.",
			wantEnabled:    "",
			wantDays:       "45",
		},
		{
			name:           "duplicate enabled rejected",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=true&rememberBrowserEnabled=false&lifetimeDays=30",
			wantErrorField: "rememberBrowserEnabled",
			wantErrorText:  "Choose whether to allow remembering a browser.",
			wantEnabled:    "",
			wantDays:       "30",
		},
		{
			name:           "query-only values ignored and refused as missing",
			target:         rememberBrowserSettingsPath + "?rememberBrowserEnabled=true&lifetimeDays=30",
			body:           "",
			wantErrorField: "rememberBrowserEnabled",
			wantErrorText:  "Choose whether to allow remembering a browser.",
			wantEnabled:    "",
			wantDays:       "",
		},
		{
			name:           "query-only lifetime ignored when enabled is in body",
			target:         rememberBrowserSettingsPath + "?lifetimeDays=30",
			body:           "rememberBrowserEnabled=true",
			wantErrorField: "lifetimeDays",
			wantErrorText:  "Enter how many days a browser stays remembered.",
			wantEnabled:    "true",
			wantDays:       "",
		},
		{
			name:           "missing lifetime preserves enabled",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=false",
			wantErrorField: "lifetimeDays",
			wantErrorText:  "Enter how many days a browser stays remembered.",
			wantEnabled:    "false",
			wantDays:       "",
		},
		{
			name:           "duplicate lifetime rejected while preserving enabled",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=true&lifetimeDays=30&lifetimeDays=60",
			wantErrorField: "lifetimeDays",
			wantErrorText:  "Enter the remembered-browser lifetime as a whole number of days, from 1 to 90.",
			wantEnabled:    "true",
			wantDays:       "",
		},
		{
			name:           "non-integer lifetime rejected",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=true&lifetimeDays=14.5",
			wantErrorField: "lifetimeDays",
			wantErrorText:  "Enter the remembered-browser lifetime as a whole number of days, from 1 to 90.",
			wantEnabled:    "true",
			wantDays:       "14.5",
		},
		{
			name:           "plus-prefixed lifetime rejected",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=true&lifetimeDays=%2B30",
			wantErrorField: "lifetimeDays",
			wantErrorText:  "Enter the remembered-browser lifetime as a whole number of days, from 1 to 90.",
			wantEnabled:    "true",
			wantDays:       "+30",
		},
		{
			name:           "zero days refused even while disabled",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=false&lifetimeDays=0",
			wantErrorField: "lifetimeDays",
			wantErrorText:  "The remembered-browser lifetime must be between 1 and 90 days.",
			wantEnabled:    "false",
			wantDays:       "0",
		},
		{
			name:           "negative days refused even while disabled",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=false&lifetimeDays=-5",
			wantErrorField: "lifetimeDays",
			wantErrorText:  "The remembered-browser lifetime must be between 1 and 90 days.",
			wantEnabled:    "false",
			wantDays:       "-5",
		},
		{
			name:           "over 90 days refused even while disabled",
			target:         rememberBrowserSettingsPath,
			body:           "rememberBrowserEnabled=false&lifetimeDays=91",
			wantErrorField: "lifetimeDays",
			wantErrorText:  "The remembered-browser lifetime must be between 1 and 90 days.",
			wantEnabled:    "false",
			wantDays:       "91",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newSettingsTestStore()
			apiClient := &fakeRememberBrowserAPI{
				current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
			}
			httpHelper := handlersmocks.NewHTTPHelper(t)
			var rendered map[string]interface{}
			httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
				"/admin_settings_remember_browser.html", mock.Anything).
				Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
				Return(nil).Once()

			req := handlertest.Request(http.MethodPost, tc.target,
				jwtWithSubject("admin-sub-1"),
				handlertest.WithBody(strings.NewReader(tc.body)))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))

			rec := httptest.NewRecorder()
			cache := &invalidationRecorder{}
			HandleRememberBrowserPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL).ServeHTTP(rec, req)

			assert.Equal(t, 0, apiClient.getCalls, "validation refusal must not call API")
			assert.Empty(t, apiClient.putCalls, "validation refusal must not write")
			assert.Zero(t, cache.invalidations, "validation refusal must not invalidate settings cache")
			require.NotNil(t, rendered)
			assert.Equal(t, tc.wantErrorField, rendered["errorField"])
			assert.Equal(t, tc.wantErrorText, rendered["error"])
			gotForm := rendered["settings"].(SettingsRememberBrowser)
			assert.Equal(t, tc.wantEnabled, gotForm.Enabled)
			assert.Equal(t, tc.wantDays, gotForm.LifetimeDays)
		})
	}
}

func TestHandleRememberBrowserPost_ReviewThresholdAndDirectSaves(t *testing.T) {
	t.Parallel()

	t.Run("non-destructive transitions save directly with full PUT and boundaries 1 and 90", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			curEnabled  bool
			curDays     int
			propEnabled bool
			propDays    int
		}{
			{"unchanged while enabled", true, 30, true, 30},
			{"increase to 90 while enabled", true, 30, true, 90},
			{"re-enable with boundary 1 day", false, 30, true, 1},
			{"shorten to 1 day while off", false, 30, false, 1},
			{"increase to 90 days while off", false, 30, false, 90},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := newSettingsTestStore()
				apiClient := &fakeRememberBrowserAPI{
					current: api.SettingsRememberBrowserResponse{Enabled: tc.curEnabled, LifetimeDays: tc.curDays},
				}
				httpHelper := handlersmocks.NewHTTPHelper(t)

				form := url.Values{
					"rememberBrowserEnabled": {boolString(tc.propEnabled)},
					"lifetimeDays":           {intString(tc.propDays)},
				}
				req := handlertest.Request(http.MethodPost, rememberBrowserSettingsPath,
					jwtWithSubject("admin-sub-1"),
					handlertest.WithForm(form))

				rec := httptest.NewRecorder()
				cache := &invalidationRecorder{}
				HandleRememberBrowserPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL).ServeHTTP(rec, req)

				require.Equal(t, http.StatusFound, rec.Code)
				assert.Equal(t, consoleBaseURL+rememberBrowserSettingsPath, rec.Header().Get("Location"))
				require.Len(t, apiClient.putCalls, 1)
				require.NotNil(t, apiClient.putCalls[0].Enabled)
				require.NotNil(t, apiClient.putCalls[0].LifetimeDays)
				assert.Equal(t, tc.propEnabled, *apiClient.putCalls[0].Enabled)
				assert.Equal(t, tc.propDays, *apiClient.putCalls[0].LifetimeDays)
				assert.Equal(t, 1, cache.invalidations, "direct save must invalidate settings cache")
				assert.True(t, readFlash(t, store, rec.Result().Cookies(), "savedSuccessfully"))
				assert.Empty(t, readSessionDrafts(t, store, rec.Result().Cookies()))
			})
		}
	})

	t.Run("disabling or shortening renders review directly with zero writes and never logs draft ID", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			propEnabled bool
			propDays    int
			wantDisable bool
		}{
			{"disable with same days", false, 30, true},
			{"disable with increased days", false, 60, true},
			{"shorten to 1 day while enabled", true, 1, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				logs := logtest.CaptureSlog(t)
				store := newSettingsTestStore()
				apiClient := &fakeRememberBrowserAPI{
					current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
				}
				httpHelper := handlersmocks.NewHTTPHelper(t)
				var rendered map[string]interface{}
				httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
					"/admin_settings_remember_browser_confirm.html", mock.Anything).
					Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
					Return(nil).Once()

				now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
				form := url.Values{
					"rememberBrowserEnabled": {boolString(tc.propEnabled)},
					"lifetimeDays":           {intString(tc.propDays)},
				}
				req := handlertest.Request(http.MethodPost, rememberBrowserSettingsPath,
					jwtWithSubject("admin-sub-1"),
					handlertest.WithForm(form))

				rec := httptest.NewRecorder()
				cache := &invalidationRecorder{}
				handleRememberBrowserPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL, func() time.Time { return now }).ServeHTTP(rec, req)

				assert.Equal(t, http.StatusOK, rec.Code)
				assert.Empty(t, rec.Header().Get("Location"), "review must render directly without redirect")
				assert.Empty(t, apiClient.putCalls, "review must make zero writes")
				assert.Zero(t, cache.invalidations, "review must not invalidate settings cache")

				require.NotNil(t, rendered)
				draftID := rendered["draftId"].(string)
				require.NotEmpty(t, draftID)
				assert.Equal(t, tc.wantDisable, rendered["isDisabling"])
				assert.Equal(t, "true", rendered["currentEnabled"])
				assert.Equal(t, "30", rendered["currentLifetimeDays"])
				assert.Equal(t, boolString(tc.propEnabled), rendered["proposedEnabled"])
				assert.Equal(t, intString(tc.propDays), rendered["proposedLifetimeDays"])

				drafts := readSessionDrafts(t, store, rec.Result().Cookies())
				require.Len(t, drafts, 1)
				assert.Equal(t, draftID, drafts[0].ID)
				assert.Equal(t, "admin-sub-1", drafts[0].Subject)
				assert.Equal(t, now.Add(30*time.Minute).Unix(), drafts[0].ExpiresAt)

				for _, entry := range logs.Records() {
					assert.NotContains(t, entry.Message, draftID)
					for _, v := range entry.Attrs {
						assert.NotContains(t, v, draftID)
					}
				}
			})
		}
	})

	t.Run("failed session save during draft creation returns 500 without rendering review or writing", func(t *testing.T) {
		base := newSettingsTestStore()
		store := &failingSaveStore{Store: base, failSave: true, saveErr: errs.New("session store down")}
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var gotErr error
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { gotErr = args.Get(2).(error) }).Once()

		form := url.Values{"rememberBrowserEnabled": {"false"}, "lifetimeDays": {"30"}}
		req := handlertest.Request(http.MethodPost, rememberBrowserSettingsPath,
			jwtWithSubject("admin-sub-1"),
			handlertest.WithForm(form))

		cache := &invalidationRecorder{}
		HandleRememberBrowserPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		require.Error(t, gotErr)
		assert.Empty(t, apiClient.putCalls)
		assert.Zero(t, cache.invalidations)
	})
}

func TestHandleRememberBrowserConfirmPost_SecurityLifecycleAndDrift(t *testing.T) {
	t.Parallel()

	startReviewWithVerification := func(
		t *testing.T,
		store sessionstore.Store,
		apiClient *fakeRememberBrowserAPI,
		sub string,
		propEnabled bool,
		propDays int,
		propVerification string,
		now time.Time,
		cookies []*http.Cookie,
	) (string, []*http.Cookie) {
		t.Helper()
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_remember_browser_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		form := url.Values{
			"rememberBrowserEnabled": {boolString(propEnabled)},
			"lifetimeDays":           {intString(propDays)},
		}
		if propVerification != "" {
			form.Set("adminVerification", propVerification)
		}
		req := handlertest.Request(http.MethodPost, rememberBrowserSettingsPath,
			jwtWithSubject(sub), handlertest.WithForm(form))
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		handleRememberBrowserPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL, func() time.Time { return now }).ServeHTTP(rec, req)
		assert.Zero(t, cache.invalidations)
		require.NotNil(t, rendered)
		outCookies := rec.Result().Cookies()
		if len(outCookies) == 0 {
			outCookies = cookies
		}
		return rendered["draftId"].(string), outCookies
	}

	startReview := func(
		t *testing.T,
		store sessionstore.Store,
		apiClient *fakeRememberBrowserAPI,
		sub string,
		propEnabled bool,
		propDays int,
		now time.Time,
		cookies []*http.Cookie,
	) (string, []*http.Cookie) {
		t.Helper()
		return startReviewWithVerification(t, store, apiClient, sub, propEnabled, propDays, "", now, cookies)
	}

	confirmReq := func(sub string, cookies []*http.Cookie, form url.Values, rawQuery string) *http.Request {
		target := rememberBrowserSettingsPath + "/confirm"
		if rawQuery != "" {
			target += "?" + rawQuery
		}
		req := handlertest.Request(http.MethodPost, target, jwtWithSubject(sub), handlertest.WithForm(form))
		req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
		for _, c := range cookies {
			req.AddCookie(c)
		}
		return req
	}

	t.Run("exact confirmation executes one full PUT and replay is refused", func(t *testing.T) {
		t.Parallel()
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		draftID, cookies := startReview(t, store, apiClient, "sub-1", false, 30, t0, nil)

		form := url.Values{
			"draft":                       {draftID},
			"expectedCurrentEnabled":      {"true"},
			"expectedCurrentLifetimeDays": {"30"},
			"proposedEnabled":             {"false"},
			"proposedLifetimeDays":        {"30"},
		}
		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		// Still valid at 29m59s.
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(29*time.Minute + 59*time.Second) }).
			ServeHTTP(rec, confirmReq("sub-1", cookies, form, ""))

		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, consoleBaseURL+rememberBrowserSettingsPath, rec.Header().Get("Location"))
		require.Len(t, apiClient.putCalls, 1)
		assert.False(t, *apiClient.putCalls[0].Enabled)
		assert.Equal(t, 30, *apiClient.putCalls[0].LifetimeDays)
		assert.Equal(t, 1, cache.invalidations, "confirmed save must invalidate settings cache")
		assert.True(t, readFlash(t, store, cookies, "savedSuccessfully"))

		// Replaying the already-used draft must make zero additional PUTs and set draftExpired.
		replayRec := httptest.NewRecorder()
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(29*time.Minute + 59*time.Second) }).
			ServeHTTP(replayRec, confirmReq("sub-1", cookies, form, ""))

		require.Equal(t, http.StatusFound, replayRec.Code)
		assert.Len(t, apiClient.putCalls, 1, "replayed draft must not write again")
		assert.Equal(t, 1, cache.invalidations, "replayed draft must not invalidate settings cache")
		assert.True(t, readFlash(t, store, cookies, "draftExpired"))
	})

	t.Run("confirming shortening draft with adminVerification selective sends selective in PUT and invalidates cache", func(t *testing.T) {
		t.Parallel()
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{
				Enabled:           true,
				LifetimeDays:      30,
				AdminVerification: "trust",
			},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		draftID, cookies := startReviewWithVerification(t, store, apiClient, "sub-1", true, 14, "selective", t0, nil)

		form := url.Values{
			"draft":                       {draftID},
			"expectedCurrentEnabled":      {"true"},
			"expectedCurrentLifetimeDays": {"30"},
			"proposedEnabled":             {"true"},
			"proposedLifetimeDays":        {"14"},
		}
		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(time.Minute) }).
			ServeHTTP(rec, confirmReq("sub-1", cookies, form, ""))

		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, consoleBaseURL+rememberBrowserSettingsPath, rec.Header().Get("Location"))
		require.Len(t, apiClient.putCalls, 1)
		require.NotNil(t, apiClient.putCalls[0].Enabled)
		require.NotNil(t, apiClient.putCalls[0].LifetimeDays)
		require.NotNil(t, apiClient.putCalls[0].AdminVerification)
		assert.True(t, *apiClient.putCalls[0].Enabled)
		assert.Equal(t, 14, *apiClient.putCalls[0].LifetimeDays)
		assert.Equal(t, "selective", *apiClient.putCalls[0].AdminVerification)
		assert.Equal(t, 1, cache.invalidations)
		assert.True(t, readFlash(t, store, cookies, "savedSuccessfully"))
	})

	t.Run("expired draft at exact 30 minutes writes nothing and announces fresh start", func(t *testing.T) {
		t.Parallel()
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		draftID, cookies := startReview(t, store, apiClient, "sub-1", true, 14, t0, nil)

		form := url.Values{
			"draft":                       {draftID},
			"expectedCurrentEnabled":      {"true"},
			"expectedCurrentLifetimeDays": {"30"},
			"proposedEnabled":             {"true"},
			"proposedLifetimeDays":        {"14"},
		}
		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(30 * time.Minute) }).
			ServeHTTP(rec, confirmReq("sub-1", cookies, form, ""))

		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, consoleBaseURL+rememberBrowserSettingsPath, rec.Header().Get("Location"))
		assert.Empty(t, apiClient.putCalls)
		assert.Zero(t, cache.invalidations)
		assert.True(t, readFlash(t, store, cookies, "draftExpired"))

		// Unlimited fresh reviews work after expiry.
		freshID, cookies2 := startReview(t, store, apiClient, "sub-1", true, 14, t0.Add(31*time.Minute), cookies)
		assert.NotEqual(t, draftID, freshID)
		assert.Len(t, readSessionDrafts(t, store, cookies2), 1)
	})

	t.Run("sixth draft evicts oldest while keeping newest five", func(t *testing.T) {
		t.Parallel()
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		var cookies []*http.Cookie
		var ids []string
		for i := 0; i < 6; i++ {
			var id string
			id, cookies = startReview(t, store, apiClient, "sub-1", true, 25-i, t0.Add(time.Duration(i)*time.Second), cookies)
			ids = append(ids, id)
		}

		drafts := readSessionDrafts(t, store, cookies)
		require.Len(t, drafts, 5)
		assert.Equal(t, ids[1], drafts[0].ID)
		assert.Equal(t, ids[5], drafts[4].ID)

		// First (evicted) draft is rejected.
		recEvicted := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(time.Minute) }).
			ServeHTTP(recEvicted, confirmReq("sub-1", cookies, url.Values{
				"draft":                       {ids[0]},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"30"},
				"proposedEnabled":             {"true"},
				"proposedLifetimeDays":        {"25"},
			}, ""))
		assert.Empty(t, apiClient.putCalls)
		assert.Zero(t, cache.invalidations)
		assert.True(t, readFlash(t, store, cookies, "draftExpired"))

		// Second (oldest surviving) draft still succeeds.
		recSurviving := httptest.NewRecorder()
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(time.Minute) }).
			ServeHTTP(recSurviving, confirmReq("sub-1", cookies, url.Values{
				"draft":                       {ids[1]},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"30"},
				"proposedEnabled":             {"true"},
				"proposedLifetimeDays":        {"24"},
			}, ""))
		require.Len(t, apiClient.putCalls, 1)
		assert.Equal(t, 24, *apiClient.putCalls[0].LifetimeDays)
		assert.Equal(t, 1, cache.invalidations)
	})

	t.Run("missing, unknown, query-only, cross-session, altered, and changed-subject drafts make zero writes", func(t *testing.T) {
		t.Parallel()
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

		for _, tc := range []struct {
			name       string
			sub        string
			crossSess  bool
			rawQuery   string
			mutateForm func(draftID string) url.Values
		}{
			{
				name: "missing draft ID",
				sub:  "sub-1",
				mutateForm: func(_ string) url.Values {
					return url.Values{
						"expectedCurrentEnabled": {"true"}, "expectedCurrentLifetimeDays": {"30"},
						"proposedEnabled": {"false"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name: "unknown draft ID",
				sub:  "sub-1",
				mutateForm: func(_ string) url.Values {
					return url.Values{
						"draft": {"unknown-id"}, "expectedCurrentEnabled": {"true"},
						"expectedCurrentLifetimeDays": {"30"}, "proposedEnabled": {"false"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name:     "query-only draft ID rejected",
				sub:      "sub-1",
				rawQuery: "draft=from-query",
				mutateForm: func(_ string) url.Values {
					return url.Values{
						"expectedCurrentEnabled": {"true"}, "expectedCurrentLifetimeDays": {"30"},
						"proposedEnabled": {"false"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name:      "cross-session draft rejected",
				sub:       "sub-1",
				crossSess: true,
				mutateForm: func(id string) url.Values {
					return url.Values{
						"draft": {id}, "expectedCurrentEnabled": {"true"},
						"expectedCurrentLifetimeDays": {"30"}, "proposedEnabled": {"false"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name: "changed subject clears drafts and rejects",
				sub:  "sub-other",
				mutateForm: func(id string) url.Values {
					return url.Values{
						"draft": {id}, "expectedCurrentEnabled": {"true"},
						"expectedCurrentLifetimeDays": {"30"}, "proposedEnabled": {"false"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name: "altered current switch rejected",
				sub:  "sub-1",
				mutateForm: func(id string) url.Values {
					return url.Values{
						"draft": {id}, "expectedCurrentEnabled": {"false"},
						"expectedCurrentLifetimeDays": {"30"}, "proposedEnabled": {"false"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name: "altered proposed switch rejected",
				sub:  "sub-1",
				mutateForm: func(id string) url.Values {
					return url.Values{
						"draft": {id}, "expectedCurrentEnabled": {"true"},
						"expectedCurrentLifetimeDays": {"30"}, "proposedEnabled": {"true"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name: "missing proposed switch rejected",
				sub:  "sub-1",
				mutateForm: func(id string) url.Values {
					return url.Values{
						"draft": {id}, "expectedCurrentEnabled": {"true"},
						"expectedCurrentLifetimeDays": {"30"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name: "invalid proposed switch rejected",
				sub:  "sub-1",
				mutateForm: func(id string) url.Values {
					return url.Values{
						"draft": {id}, "expectedCurrentEnabled": {"true"},
						"expectedCurrentLifetimeDays": {"30"}, "proposedEnabled": {"invalid"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
			{
				name: "altered proposed lifetime rejected",
				sub:  "sub-1",
				mutateForm: func(id string) url.Values {
					return url.Values{
						"draft": {id}, "expectedCurrentEnabled": {"true"},
						"expectedCurrentLifetimeDays": {"30"}, "proposedEnabled": {"false"}, "proposedLifetimeDays": {"1"},
					}
				},
			},
			{
				name: "altered expected current lifetime rejected",
				sub:  "sub-1",
				mutateForm: func(id string) url.Values {
					return url.Values{
						"draft": {id}, "expectedCurrentEnabled": {"true"},
						"expectedCurrentLifetimeDays": {"60"}, "proposedEnabled": {"false"}, "proposedLifetimeDays": {"30"},
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				store := newSettingsTestStore()
				apiClient := &fakeRememberBrowserAPI{
					current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
				}
				draftID, cookies := startReview(t, store, apiClient, "sub-1", false, 30, t0, nil)
				submitCookies := cookies
				if tc.crossSess {
					submitCookies = nil
				}
				rawQuery := tc.rawQuery
				if rawQuery == "draft=from-query" {
					rawQuery = "draft=" + url.QueryEscape(draftID)
				}
				rec := httptest.NewRecorder()
				cache := &invalidationRecorder{}
				handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
					func() time.Time { return t0.Add(time.Minute) }).
					ServeHTTP(rec, confirmReq(tc.sub, submitCookies, tc.mutateForm(draftID), rawQuery))

				require.Equal(t, http.StatusFound, rec.Code)
				assert.Equal(t, consoleBaseURL+rememberBrowserSettingsPath, rec.Header().Get("Location"))
				assert.Empty(t, apiClient.putCalls, "refused confirm must not write")
				assert.Zero(t, cache.invalidations, "refused confirm must not invalidate settings cache")
				if tc.sub == "sub-other" {
					assert.Empty(t, readSessionDrafts(t, store, cookies), "subject change must clear drafts")
				}
			})
		}
	})

	t.Run("seeded draft with bogus ProposedVerification redirects with draftExpired and zero PUTs", func(t *testing.T) {
		t.Parallel()
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{
				Enabled:           true,
				LifetimeDays:      30,
				AdminVerification: "trust",
			},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

		seedReq := httptest.NewRequest(http.MethodGet, rememberBrowserSettingsPath, nil)
		seedRec := httptest.NewRecorder()
		sess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		encoded, err := json.Marshal([]rememberBrowserDraft{{
			ID:                   "draft-bogus-verification",
			Subject:              "sub-1",
			CurrentEnabled:       true,
			CurrentLifetimeDays:  30,
			ProposedEnabled:      true,
			ProposedLifetimeDays: 14,
			CurrentVerification:  "trust",
			ProposedVerification: "bogus",
			ExpiresAt:            t0.Add(30 * time.Minute).Unix(),
		}})
		require.NoError(t, err)
		sess.Values[sessionkeys.RememberBrowserSettingsDrafts] = string(encoded)
		require.NoError(t, store.Save(seedReq, seedRec, sess))
		cookies := seedRec.Result().Cookies()

		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(time.Minute) }).
			ServeHTTP(rec, confirmReq("sub-1", cookies, url.Values{
				"draft":                       {"draft-bogus-verification"},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"30"},
				"proposedEnabled":             {"true"},
				"proposedLifetimeDays":        {"14"},
			}, ""))

		require.Equal(t, http.StatusFound, rec.Code)
		assert.Equal(t, consoleBaseURL+rememberBrowserSettingsPath, rec.Header().Get("Location"))
		assert.Empty(t, apiClient.putCalls, "bogus ProposedVerification must make zero PUTs")
		assert.Zero(t, cache.invalidations, "bogus ProposedVerification must not invalidate settings cache")
		assert.True(t, readFlash(t, store, cookies, "draftExpired"))
	})

	t.Run("drift that still needs review makes zero writes and offers fresh review", func(t *testing.T) {
		t.Parallel()
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		draftID, cookies := startReview(t, store, apiClient, "sub-1", true, 10, t0, nil)

		// Another administrator changed lifetime to 20 before confirmation.
		apiClient.current.LifetimeDays = 20

		httpHelper := handlersmocks.NewHTTPHelper(t)
		var driftBind map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_remember_browser_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { driftBind = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		handleRememberBrowserConfirmPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(time.Minute) }).
			ServeHTTP(rec, confirmReq("sub-1", cookies, url.Values{
				"draft":                       {draftID},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"30"},
				"proposedEnabled":             {"true"},
				"proposedLifetimeDays":        {"10"},
			}, ""))

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, apiClient.putCalls, "drift must make zero writes")
		assert.Zero(t, cache.invalidations, "drift must not invalidate settings cache")
		require.NotNil(t, driftBind)
		newDraftID := driftBind["draftId"].(string)
		assert.NotEqual(t, draftID, newDraftID)
		assert.Equal(t, "20", driftBind["currentLifetimeDays"])
		assert.Equal(t, "10", driftBind["proposedLifetimeDays"])
		assert.Contains(t, driftBind["error"], "changed while you were reviewing")

		// Confirming the fresh review succeeds with one PUT.
		rec2 := httptest.NewRecorder()
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(2 * time.Minute) }).
			ServeHTTP(rec2, confirmReq("sub-1", cookies, url.Values{
				"draft":                       {newDraftID},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"20"},
				"proposedEnabled":             {"true"},
				"proposedLifetimeDays":        {"10"},
			}, ""))
		require.Equal(t, http.StatusFound, rec2.Code)
		require.Len(t, apiClient.putCalls, 1)
		assert.Equal(t, 10, *apiClient.putCalls[0].LifetimeDays)
		assert.Equal(t, 1, cache.invalidations)
	})

	t.Run("concurrent AdminVerification drift during confirm makes zero writes and offers fresh review", func(t *testing.T) {
		t.Parallel()
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{
				Enabled:           true,
				LifetimeDays:      30,
				AdminVerification: "trust",
			},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		draftID, cookies := startReviewWithVerification(t, store, apiClient, "sub-1", true, 14, "selective", t0, nil)

		// Another administrator changed AdminVerification before confirmation.
		apiClient.current.AdminVerification = "entry"

		httpHelper := handlersmocks.NewHTTPHelper(t)
		var driftBind map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_remember_browser_confirm.html", mock.Anything).
			Run(func(args mock.Arguments) { driftBind = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		handleRememberBrowserConfirmPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(time.Minute) }).
			ServeHTTP(rec, confirmReq("sub-1", cookies, url.Values{
				"draft":                       {draftID},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"30"},
				"proposedEnabled":             {"true"},
				"proposedLifetimeDays":        {"14"},
			}, ""))

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, apiClient.putCalls, "AdminVerification drift must make zero writes")
		assert.Zero(t, cache.invalidations, "AdminVerification drift must not invalidate settings cache")
		require.NotNil(t, driftBind)
		newDraftID := driftBind["draftId"].(string)
		assert.NotEqual(t, draftID, newDraftID)
		assert.Equal(t, "selective", driftBind["proposedVerification"])
		assert.Contains(t, driftBind["error"], "changed while you were reviewing")

		// Confirming the fresh review succeeds with one PUT carrying selective.
		rec2 := httptest.NewRecorder()
		handleRememberBrowserConfirmPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(2 * time.Minute) }).
			ServeHTTP(rec2, confirmReq("sub-1", cookies, url.Values{
				"draft":                       {newDraftID},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"30"},
				"proposedEnabled":             {"true"},
				"proposedLifetimeDays":        {"14"},
			}, ""))
		require.Equal(t, http.StatusFound, rec2.Code)
		require.Len(t, apiClient.putCalls, 1)
		require.NotNil(t, apiClient.putCalls[0].AdminVerification)
		assert.Equal(t, "selective", *apiClient.putCalls[0].AdminVerification)
		assert.Equal(t, 14, *apiClient.putCalls[0].LifetimeDays)
		assert.Equal(t, 1, cache.invalidations)
	})

	t.Run("drift that no longer needs review makes zero writes and returns to settings form with fresh state", func(t *testing.T) {
		t.Parallel()
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		draftID, cookies := startReview(t, store, apiClient, "sub-1", false, 30, t0, nil)

		// Another administrator already disabled it.
		apiClient.current.Enabled = false

		httpHelper := handlersmocks.NewHTTPHelper(t)
		var formBind map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_remember_browser.html", mock.Anything).
			Run(func(args mock.Arguments) { formBind = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		handleRememberBrowserConfirmPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(time.Minute) }).
			ServeHTTP(rec, confirmReq("sub-1", cookies, url.Values{
				"draft":                       {draftID},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"30"},
				"proposedEnabled":             {"false"},
				"proposedLifetimeDays":        {"30"},
			}, ""))

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Empty(t, apiClient.putCalls)
		assert.Zero(t, cache.invalidations)
		require.NotNil(t, formBind)
		assert.Contains(t, formBind["error"], "nothing was saved")
		assert.Equal(t, "false", formBind["settings"].(SettingsRememberBrowser).Enabled)
	})

	t.Run("failed session save during consumption stops before reading or writing API", func(t *testing.T) {
		t.Parallel()
		base := newSettingsTestStore()
		store := &failingSaveStore{Store: base, saveErr: errors.New("save failed")}
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: true, LifetimeDays: 30},
		}
		t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
		draftID, cookies := startReview(t, store, apiClient, "sub-1", false, 30, t0, nil)
		getsBefore := apiClient.getCalls

		store.failSave = true
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var gotErr error
		httpHelper.On("InternalServerError", mock.Anything, mock.Anything, mock.Anything).
			Run(func(args mock.Arguments) { gotErr = args.Get(2).(error) }).Once()

		cache := &invalidationRecorder{}
		handleRememberBrowserConfirmPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL,
			func() time.Time { return t0.Add(time.Minute) }).
			ServeHTTP(httptest.NewRecorder(), confirmReq("sub-1", cookies, url.Values{
				"draft":                       {draftID},
				"expectedCurrentEnabled":      {"true"},
				"expectedCurrentLifetimeDays": {"30"},
				"proposedEnabled":             {"false"},
				"proposedLifetimeDays":        {"30"},
			}, ""))

		require.Error(t, gotErr)
		assert.Equal(t, getsBefore, apiClient.getCalls, "failed consume save must stop before API re-read")
		assert.Empty(t, apiClient.putCalls, "failed consume save must never write")
		assert.Zero(t, cache.invalidations)
	})
}

func TestHandleRememberBrowserPost_ErrorClassifiersAndStepUp(t *testing.T) {
	t.Parallel()

	t.Run("step-up 401 handled before generic errors and discards pending drafts", func(t *testing.T) {
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: false, LifetimeDays: 30},
			putErr: &apiclient.APIError{
				StatusCode: http.StatusUnauthorized,
				Code:       "INSUFFICIENT_USER_AUTHENTICATION",
				Message:    "Fresh authentication required",
			},
		}
		// Seed a prior draft in session.
		seedReq := httptest.NewRequest(http.MethodGet, rememberBrowserSettingsPath, nil)
		seedRec := httptest.NewRecorder()
		sess, err := store.Get(seedReq, builtin.AdminConsoleSessionName)
		require.NoError(t, err)
		sess.Values[sessionkeys.RememberBrowserSettingsDrafts] = `[{"id":"old-draft","sub":"sub-1"}]`
		require.NoError(t, store.Save(seedReq, seedRec, sess))
		cookies := seedRec.Result().Cookies()

		signIn := &recordingStepUpPreparer{}
		req := handlertest.Request(http.MethodPost, rememberBrowserSettingsPath,
			jwtWithSubject("sub-1"),
			handlertest.WithForm(url.Values{"rememberBrowserEnabled": {"true"}, "lifetimeDays": {"30"}}))
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		h := handlersmocks.NewHTTPHelper(t)
		handlertest.ExpectRender(h, "/layouts/no_menu_layout.html", "/verify.html").Once()
		HandleRememberBrowserPost(h, store, apiClient, cache, signIn, consoleBaseURL).ServeHTTP(rec, req)

		assert.True(t, signIn.called)
		assert.Equal(t, consoleBaseURL+rememberBrowserSettingsPath+"?signed_in_again=1", signIn.back)
		assert.Empty(t, rec.Header().Get("Location"))
		assert.Empty(t, readSessionDrafts(t, store, cookies), "pending drafts must be cleared on step-up")
		assert.Zero(t, cache.invalidations, "step-up must not invalidate settings cache")
	})

	t.Run("401 invalid_token stays on session-ended path", func(t *testing.T) {
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: false, LifetimeDays: 30},
			putErr: &apiclient.APIError{
				StatusCode: http.StatusUnauthorized,
				Code:       "invalid_token",
				Message:    "Token expired",
			},
		}
		signIn := &recordingStepUpPreparer{}
		req := handlertest.Request(http.MethodPost, rememberBrowserSettingsPath,
			jwtWithSubject("sub-1"),
			handlertest.WithForm(url.Values{"rememberBrowserEnabled": {"true"}, "lifetimeDays": {"30"}}))
		rec := httptest.NewRecorder()
		cache := &invalidationRecorder{}
		HandleRememberBrowserPost(handlersmocks.NewHTTPHelper(t), store, apiClient, cache, signIn, consoleBaseURL).ServeHTTP(rec, req)

		assert.False(t, signIn.called)
		assert.Zero(t, cache.invalidations)
		require.Equal(t, http.StatusFound, rec.Code)
		assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "/auth/session-ended"))
	})

	t.Run("403 INSUFFICIENT_SCOPE routes through classifier and preserves submitted choices", func(t *testing.T) {
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: false, LifetimeDays: 30},
			putErr: &apiclient.APIError{
				StatusCode: http.StatusForbidden,
				Code:       "INSUFFICIENT_SCOPE",
				Message:    "Missing scope",
			},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_remember_browser.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, rememberBrowserSettingsPath,
			jwtWithSubject("sub-1"),
			handlertest.WithForm(url.Values{"rememberBrowserEnabled": {"true"}, "lifetimeDays": {"45"}}))
		req = req.WithContext(i18n.WithLocale(req.Context(), true, "en"))
		cache := &invalidationRecorder{}
		HandleRememberBrowserPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, cache.invalidations)
		require.NotNil(t, rendered)
		assert.Empty(t, rendered["errorField"])
		assert.Equal(t, i18n.T(req.Context(), "adminconsole.refusal.insufficient_scope"), rendered["error"])
		got := rendered["settings"].(SettingsRememberBrowser)
		assert.Equal(t, "true", got.Enabled)
		assert.Equal(t, "45", got.LifetimeDays)
	})

	t.Run("API field error maps to its own field", func(t *testing.T) {
		store := newSettingsTestStore()
		apiClient := &fakeRememberBrowserAPI{
			current: api.SettingsRememberBrowserResponse{Enabled: false, LifetimeDays: 30},
			putErr: &apiclient.APIError{
				StatusCode: http.StatusBadRequest,
				Code:       i18n.ErrCodeSettingsRememberBrowserLifetimeDaysOutOfRange,
				Message:    "The remembered-browser lifetime must be between 1 and 90 days.",
			},
		}
		httpHelper := handlersmocks.NewHTTPHelper(t)
		var rendered map[string]interface{}
		httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
			"/admin_settings_remember_browser.html", mock.Anything).
			Run(func(args mock.Arguments) { rendered = args.Get(4).(map[string]interface{}) }).
			Return(nil).Once()

		req := handlertest.Request(http.MethodPost, rememberBrowserSettingsPath,
			jwtWithSubject("sub-1"),
			handlertest.WithForm(url.Values{"rememberBrowserEnabled": {"true"}, "lifetimeDays": {"45"}}))
		cache := &invalidationRecorder{}
		HandleRememberBrowserPost(httpHelper, store, apiClient, cache, &recordingStepUpPreparer{}, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Zero(t, cache.invalidations)
		require.NotNil(t, rendered)
		assert.Equal(t, "lifetimeDays", rendered["errorField"])
		assert.Equal(t, "The remembered-browser lifetime must be between 1 and 90 days.", rendered["error"])
	})
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func intString(n int) string {
	return strconv.Itoa(n)
}
