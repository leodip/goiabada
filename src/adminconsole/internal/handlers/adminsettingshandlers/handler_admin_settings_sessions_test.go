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
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// sessionsAPI answers the stored session settings and records the save the page sends.
type sessionsAPI struct {
	sent      *api.UpdateSettingsSessionsRequest
	updateErr error
}

func (a *sessionsAPI) GetSettingsSessions(context.Context, string) (*api.SettingsSessionsResponse, error) {
	return &api.SettingsSessionsResponse{
		UserSessionIdleTimeoutInSeconds:  7200,
		UserSessionMaxLifetimeInSeconds:  86400,
		MaxUserSessionsPerUser:           20,
		KeepSignedIn:                     "never",
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
	}, nil
}

func (a *sessionsAPI) UpdateSettingsSessions(_ context.Context, _ string, request *api.UpdateSettingsSessionsRequest) (*api.SettingsSessionsResponse, error) {
	a.sent = request
	if a.updateErr != nil {
		return nil, a.updateErr
	}
	return &api.SettingsSessionsResponse{}, nil
}

// The page shows the per-user session cap beside the two lifetimes (#564 decision 6), and whether
// users stay signed in after the browser closes (#743 decision 4).
func TestHandleSessionsGet_ShowsTheCapAndKeepSignedInBesideTheLifetimes(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	var bind map[string]interface{}
	httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
		"/admin_settings_sessions.html", mock.Anything).
		Run(func(args mock.Arguments) { bind = args.Get(4).(map[string]interface{}) }).
		Return(nil).Once()

	req := handlertest.Request(http.MethodGet, "/admin/settings/sessions", handlertest.WithAccessToken())
	HandleSessionsGet(httpHelper, newSettingsTestStore(), &sessionsAPI{}).ServeHTTP(httptest.NewRecorder(), req)

	require.NotNil(t, bind)
	assert.Equal(t, SettingsSessionGet{
		UserSessionIdleTimeoutInSeconds:  7200,
		UserSessionMaxLifetimeInSeconds:  86400,
		MaxUserSessionsPerUser:           20,
		KeepSignedIn:                     "never",
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
	}, bind["settings"])
}

// The save always sends the cap, as entered. 0 is a cap, no limit, so it is sent as 0.
func TestHandleSessionsPost_AlwaysSendsTheCap(t *testing.T) {
	for _, entered := range []struct {
		value string
		sent  int
	}{{"5", 5}, {"0", 0}, {" 12 ", 12}} {
		t.Run(entered.value, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			apiClient := &sessionsAPI{}

			req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"userSessionIdleTimeoutInSeconds":  {"3600"},
					"userSessionMaxLifetimeInSeconds":  {"43200"},
					"maxUserSessionsPerUser":           {entered.value},
					"keepSignedIn":                     {"ask"},
					"keepSignedInIdleTimeoutInSeconds": {" 604800 "},
					"keepSignedInMaxLifetimeInSeconds": {"2592000"},
				}))
			w := httptest.NewRecorder()
			HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

			assert.Equal(t, http.StatusFound, w.Code)
			require.NotNil(t, apiClient.sent)
			assert.Equal(t, 3600, apiClient.sent.UserSessionIdleTimeoutInSeconds)
			assert.Equal(t, 43200, apiClient.sent.UserSessionMaxLifetimeInSeconds)
			require.NotNil(t, apiClient.sent.MaxUserSessionsPerUser, "the cap is always sent")
			assert.Equal(t, entered.sent, *apiClient.sent.MaxUserSessionsPerUser)
			require.NotNil(t, apiClient.sent.KeepSignedInIdleTimeoutInSeconds, "kept idle is always sent")
			assert.Equal(t, 604800, *apiClient.sent.KeepSignedInIdleTimeoutInSeconds)
			require.NotNil(t, apiClient.sent.KeepSignedInMaxLifetimeInSeconds, "kept max is always sent")
			assert.Equal(t, 2592000, *apiClient.sent.KeepSignedInMaxLifetimeInSeconds)
		})
	}
}

// A value that is not a whole number is refused in the console, at its field, and nothing is sent:
// sent as 0, a lifetime would be refused as not greater than zero, and the cap would be off.
func TestHandleSessionsPost_RefusesAValueThatIsNotAWholeNumberAtItsField(t *testing.T) {
	testCases := []struct {
		name, field, message string
	}{
		{"userSessionIdleTimeoutInSeconds", "userSessionIdleTimeoutInSeconds", "Enter the idle timeout as a whole number of seconds using digits 0 to 9."},
		{"userSessionMaxLifetimeInSeconds", "userSessionMaxLifetimeInSeconds", "Enter the maximum lifetime as a whole number of seconds using digits 0 to 9."},
		{"maxUserSessionsPerUser", "maxUserSessionsPerUser", "Enter the maximum sessions per user as a whole number, from 0 to 1000."},
		{"keepSignedInIdleTimeoutInSeconds", "keepSignedInIdleTimeoutInSeconds", "Enter the idle timeout when kept signed in as a whole number of seconds using digits 0 to 9."},
		{"keepSignedInMaxLifetimeInSeconds", "keepSignedInMaxLifetimeInSeconds", "Enter the maximum lifetime when kept signed in as a whole number of seconds using digits 0 to 9."},
	}
	for _, tc := range testCases {
		for _, entered := range []string{"abc", ""} {
			t.Run(tc.name+" "+entered, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
				apiClient := &sessionsAPI{}
				form := url.Values{
					"userSessionIdleTimeoutInSeconds":  {"3600"},
					"userSessionMaxLifetimeInSeconds":  {"43200"},
					"maxUserSessionsPerUser":           {"20"},
					"keepSignedIn":                     {"ask"},
					"keepSignedInIdleTimeoutInSeconds": {"604800"},
					"keepSignedInMaxLifetimeInSeconds": {"2592000"},
				}
				form.Set(tc.field, entered)

				req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
					handlertest.WithAccessToken(), handlertest.WithForm(form))
				HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

				assert.Nil(t, apiClient.sent, "nothing is sent")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, tc.message, bind["error"])
				assert.Equal(t, tc.field, bind["errorField"])
			})
		}
	}
}

// A refused save redraws the form with the cap as it was entered, beside the auth server's refusal,
// which marks the field its code names.
func TestHandleSessionsPost_ARefusedSaveRedrawsTheCapAsEntered(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	var bind map[string]interface{}
	httpHelper.On("RenderTemplate", mock.Anything, mock.Anything, "/layouts/menu_layout.html",
		"/admin_settings_sessions.html", mock.Anything).
		Run(func(args mock.Arguments) { bind = args.Get(4).(map[string]interface{}) }).
		Return(nil).Once()
	refusal := "The maximum sessions per user must be between 0 and 1000."
	apiClient := &sessionsAPI{updateErr: &apiclient.APIError{Code: "handler.settings_sessions.max_sessions_per_user_out_of_range",
		Message: refusal, StatusCode: http.StatusBadRequest}}

	req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
		handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
			"userSessionIdleTimeoutInSeconds":  {"3600"},
			"userSessionMaxLifetimeInSeconds":  {"43200"},
			"maxUserSessionsPerUser":           {"1001"},
			"keepSignedIn":                     {"always"},
			"keepSignedInIdleTimeoutInSeconds": {"172800"},
			"keepSignedInMaxLifetimeInSeconds": {"1209600"},
		}))
	HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	require.NotNil(t, bind)
	assert.Equal(t, refusal, bind["error"])
	assert.Equal(t, "maxUserSessionsPerUser", bind["errorField"], "the refusal's code names its field")
	assert.Equal(t, SettingsSessionPost{
		UserSessionIdleTimeoutInSeconds:  "3600",
		UserSessionMaxLifetimeInSeconds:  "43200",
		MaxUserSessionsPerUser:           "1001",
		KeepSignedIn:                     "always",
		KeepSignedInIdleTimeoutInSeconds: "172800",
		KeepSignedInMaxLifetimeInSeconds: "1209600",
	}, bind["settings"])
}

// The save sends the mode chosen, as its wire value, for each of the three radio buttons.
func TestHandleSessionsPost_SendsTheKeepSignedInModeChosen(t *testing.T) {
	for _, mode := range []string{"always", "ask", "never"} {
		t.Run(mode, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			apiClient := &sessionsAPI{}

			req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"userSessionIdleTimeoutInSeconds":  {"3600"},
					"userSessionMaxLifetimeInSeconds":  {"43200"},
					"maxUserSessionsPerUser":           {"20"},
					"keepSignedIn":                     {mode},
					"keepSignedInIdleTimeoutInSeconds": {"604800"},
					"keepSignedInMaxLifetimeInSeconds": {"2592000"},
				}))
			w := httptest.NewRecorder()
			HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

			assert.Equal(t, http.StatusFound, w.Code)
			require.NotNil(t, apiClient.sent)
			assert.Equal(t, mode, apiClient.sent.KeepSignedIn)
		})
	}
}

// With no mode chosen the save sends none, and the auth server's refusal comes back at the radio
// buttons, with the other fields as entered.
func TestHandleSessionsPost_ARefusedKeepSignedInIsMarkedAtItsRadioButtons(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
	refusal := "Choose whether users stay signed in after the browser closes."
	apiClient := &sessionsAPI{updateErr: &apiclient.APIError{Code: "handler.settings_sessions.keep_signed_in_required",
		Message: refusal, StatusCode: http.StatusBadRequest}}

	req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
		handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
			"userSessionIdleTimeoutInSeconds":  {"3600"},
			"userSessionMaxLifetimeInSeconds":  {"43200"},
			"maxUserSessionsPerUser":           {"20"},
			"keepSignedInIdleTimeoutInSeconds": {"604800"},
			"keepSignedInMaxLifetimeInSeconds": {"2592000"},
		}))
	HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	require.NotNil(t, apiClient.sent)
	assert.Empty(t, apiClient.sent.KeepSignedIn, "no mode is chosen for the administrator")
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, refusal, bind["error"])
	assert.Equal(t, "keepSignedIn", bind["errorField"])
}

// Each kept-lifetime API refusal code maps to its own field on the Sessions form (#1107 decision 4).
func TestHandleSessionsPost_MapsEachKeptLifetimeRefusalToItsField(t *testing.T) {
	testCases := []struct {
		code  string
		field string
	}{
		{"handler.settings_sessions.keep_signed_in_idle_timeout_required", "keepSignedInIdleTimeoutInSeconds"},
		{"handler.settings_sessions.keep_signed_in_idle_timeout_not_positive", "keepSignedInIdleTimeoutInSeconds"},
		{"handler.settings_sessions.keep_signed_in_idle_timeout_too_large", "keepSignedInIdleTimeoutInSeconds"},
		{"handler.settings_sessions.keep_signed_in_idle_timeout_above_max_lifetime", "keepSignedInIdleTimeoutInSeconds"},
		{"handler.settings_sessions.keep_signed_in_idle_timeout_below_regular", "keepSignedInIdleTimeoutInSeconds"},
		{"handler.settings_sessions.keep_signed_in_max_lifetime_required", "keepSignedInMaxLifetimeInSeconds"},
		{"handler.settings_sessions.keep_signed_in_max_lifetime_not_positive", "keepSignedInMaxLifetimeInSeconds"},
		{"handler.settings_sessions.keep_signed_in_max_lifetime_too_large", "keepSignedInMaxLifetimeInSeconds"},
		{"handler.settings_sessions.keep_signed_in_max_lifetime_below_regular", "keepSignedInMaxLifetimeInSeconds"},
	}
	for _, tc := range testCases {
		t.Run(tc.code, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
			apiClient := &sessionsAPI{updateErr: &apiclient.APIError{
				Code:       tc.code,
				Message:    "Refused.",
				StatusCode: http.StatusBadRequest,
			}}

			req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"userSessionIdleTimeoutInSeconds":  {"3600"},
					"userSessionMaxLifetimeInSeconds":  {"43200"},
					"maxUserSessionsPerUser":           {"20"},
					"keepSignedIn":                     {"ask"},
					"keepSignedInIdleTimeoutInSeconds": {"604800"},
					"keepSignedInMaxLifetimeInSeconds": {"2592000"},
				}))
			HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, "Refused.", bind["error"])
			assert.Equal(t, tc.field, bind["errorField"])
		})
	}
}

// The session cap and keep-signed-in choice are read from the request body alone: query values
// cannot supply them when omitted or override what the body sent (#1204 decision 6).
func TestHandleSessionsPost_ReadsCapAndKeepSignedInFromBodyOnly(t *testing.T) {
	baseForm := func() url.Values {
		return url.Values{
			"userSessionIdleTimeoutInSeconds":  {"3600"},
			"userSessionMaxLifetimeInSeconds":  {"43200"},
			"maxUserSessionsPerUser":           {"20"},
			"keepSignedIn":                     {"ask"},
			"keepSignedInIdleTimeoutInSeconds": {"604800"},
			"keepSignedInMaxLifetimeInSeconds": {"2592000"},
		}
	}

	t.Run("query-only cap is ignored and refused as missing", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
		apiClient := &sessionsAPI{}
		form := baseForm()
		form.Del("maxUserSessionsPerUser")

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions?maxUserSessionsPerUser=5",
			handlertest.WithAccessToken(), handlertest.WithForm(form))
		HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Nil(t, apiClient.sent, "nothing is sent when the cap is missing from the body")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "Enter the maximum sessions per user as a whole number, from 0 to 1000.", bind["error"])
		assert.Equal(t, "maxUserSessionsPerUser", bind["errorField"])
		assert.Empty(t, bind["settings"].(SettingsSessionPost).MaxUserSessionsPerUser)
	})

	t.Run("omitted cap without query is refused as missing", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
		apiClient := &sessionsAPI{}
		form := baseForm()
		form.Del("maxUserSessionsPerUser")

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
			handlertest.WithAccessToken(), handlertest.WithForm(form))
		HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		assert.Nil(t, apiClient.sent)
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "maxUserSessionsPerUser", bind["errorField"])
		assert.Empty(t, bind["settings"].(SettingsSessionPost).MaxUserSessionsPerUser)
	})

	t.Run("conflicting cap uses the body value", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &sessionsAPI{}
		form := baseForm()
		form.Set("maxUserSessionsPerUser", "12")

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions?maxUserSessionsPerUser=5",
			handlertest.WithAccessToken(), handlertest.WithForm(form))
		w := httptest.NewRecorder()
		HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

		assert.Equal(t, http.StatusFound, w.Code)
		require.NotNil(t, apiClient.sent)
		require.NotNil(t, apiClient.sent.MaxUserSessionsPerUser)
		assert.Equal(t, 12, *apiClient.sent.MaxUserSessionsPerUser)
	})

	t.Run("query-only keepSignedIn is ignored and sent as empty", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
		refusal := "Choose whether users stay signed in after the browser closes."
		apiClient := &sessionsAPI{updateErr: &apiclient.APIError{
			Code:       "handler.settings_sessions.keep_signed_in_required",
			Message:    refusal,
			StatusCode: http.StatusBadRequest,
		}}
		form := baseForm()
		form.Del("keepSignedIn")

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions?keepSignedIn=always",
			handlertest.WithAccessToken(), handlertest.WithForm(form))
		HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		require.NotNil(t, apiClient.sent)
		assert.Empty(t, apiClient.sent.KeepSignedIn, "query value must not supply the restart choice")
		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, refusal, bind["error"])
		assert.Equal(t, "keepSignedIn", bind["errorField"])
		assert.Empty(t, bind["settings"].(SettingsSessionPost).KeepSignedIn)
	})

	t.Run("conflicting keepSignedIn uses the body value", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &sessionsAPI{}
		form := baseForm()
		form.Set("keepSignedIn", "never")

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions?keepSignedIn=always",
			handlertest.WithAccessToken(), handlertest.WithForm(form))
		w := httptest.NewRecorder()
		HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

		assert.Equal(t, http.StatusFound, w.Code)
		require.NotNil(t, apiClient.sent)
		assert.Equal(t, "never", apiClient.sent.KeepSignedIn)
	})
}

// All four session duration fields follow decision 7's whole-number rules: optional leading '+'
// and leading zeros succeed, while zero (0, +0, -0), negative values, non-ASCII digits, decimals,
// malformed signs, above-max and overflowing values are refused at their field without calling the
// Admin API (#1204 decision 7).
func TestHandleSessionsPost_EnforcesWholeNumberAndZeroRulesOnAllDurationFields(t *testing.T) {
	baseForm := func() url.Values {
		return url.Values{
			"userSessionIdleTimeoutInSeconds":  {"3600"},
			"userSessionMaxLifetimeInSeconds":  {"43200"},
			"maxUserSessionsPerUser":           {"20"},
			"keepSignedIn":                     {"ask"},
			"keepSignedInIdleTimeoutInSeconds": {"604800"},
			"keepSignedInMaxLifetimeInSeconds": {"2592000"},
		}
	}

	t.Run("accepts leading plus, leading zeros and surrounding whitespace on all four durations", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &sessionsAPI{}

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
			handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
				"userSessionIdleTimeoutInSeconds":  {" +90 "},
				"userSessionMaxLifetimeInSeconds":  {"007200"},
				"maxUserSessionsPerUser":           {"20"},
				"keepSignedIn":                     {"ask"},
				"keepSignedInIdleTimeoutInSeconds": {"+00604800"},
				"keepSignedInMaxLifetimeInSeconds": {" +160000000 "},
			}))
		w := httptest.NewRecorder()
		HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

		assert.Equal(t, http.StatusFound, w.Code)
		require.NotNil(t, apiClient.sent)
		assert.Equal(t, 90, apiClient.sent.UserSessionIdleTimeoutInSeconds)
		assert.Equal(t, 7200, apiClient.sent.UserSessionMaxLifetimeInSeconds)
		require.NotNil(t, apiClient.sent.KeepSignedInIdleTimeoutInSeconds)
		assert.Equal(t, 604800, *apiClient.sent.KeepSignedInIdleTimeoutInSeconds)
		require.NotNil(t, apiClient.sent.KeepSignedInMaxLifetimeInSeconds)
		assert.Equal(t, 160000000, *apiClient.sent.KeepSignedInMaxLifetimeInSeconds)
	})

	fields := []struct {
		field       string
		malformed   string
		notPositive string
		tooLarge    string
	}{
		{
			field:       "userSessionIdleTimeoutInSeconds",
			malformed:   "Enter the idle timeout as a whole number of seconds using digits 0 to 9.",
			notPositive: "The idle timeout must be greater than zero.",
			tooLarge:    "The idle timeout can't be more than 160000000 seconds.",
		},
		{
			field:       "userSessionMaxLifetimeInSeconds",
			malformed:   "Enter the maximum lifetime as a whole number of seconds using digits 0 to 9.",
			notPositive: "The maximum lifetime must be greater than zero.",
			tooLarge:    "The maximum lifetime can't be more than 160000000 seconds.",
		},
		{
			field:       "keepSignedInIdleTimeoutInSeconds",
			malformed:   "Enter the idle timeout when kept signed in as a whole number of seconds using digits 0 to 9.",
			notPositive: "The idle timeout when kept signed in must be greater than zero.",
			tooLarge:    "The idle timeout when kept signed in can't be more than 160000000 seconds.",
		},
		{
			field:       "keepSignedInMaxLifetimeInSeconds",
			malformed:   "Enter the maximum lifetime when kept signed in as a whole number of seconds using digits 0 to 9.",
			notPositive: "The maximum lifetime when kept signed in must be greater than zero.",
			tooLarge:    "The maximum lifetime when kept signed in can't be more than 160000000 seconds.",
		},
	}

	for _, f := range fields {
		for _, tc := range []struct {
			name    string
			entered string
			want    string
		}{
			{"zero", "0", f.notPositive},
			{"plus zero", "+0", f.notPositive},
			{"minus zero", "-0", f.notPositive},
			{"negative", "-1", f.notPositive},
			{"negative overflow", "-999999999999999999999", f.notPositive},
			{"decimal", "1.5", f.malformed},
			{"comma decimal", "1,5", f.malformed},
			{"non-ASCII digits", "٣٠", f.malformed},
			{"malformed sign", "+-1", f.malformed},
			{"above max", "160000001", f.tooLarge},
			{"overflow", "999999999999999999999", f.tooLarge},
		} {
			t.Run(f.field+"/"+tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
				apiClient := &sessionsAPI{}
				form := baseForm()
				form.Set(f.field, tc.entered)

				req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
					handlertest.WithAccessToken(), handlertest.WithForm(form))
				HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

				assert.Nil(t, apiClient.sent, "nothing is sent to the API")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, tc.want, bind["error"])
				assert.Equal(t, f.field, bind["errorField"])
			})
		}
	}
}
