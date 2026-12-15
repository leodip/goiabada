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
	"github.com/leodip/goiabada/adminconsole/internal/duration"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/mocks"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/core/api"
)

// sessionsAPI answers the stored session settings and records the save the page sends.
type sessionsAPI struct {
	stored    *api.SettingsSessionsResponse
	sent      *api.UpdateSettingsSessionsRequest
	getErr    error
	updateErr error
}

func (a *sessionsAPI) GetSettingsSessions(context.Context, string) (*api.SettingsSessionsResponse, error) {
	if a.getErr != nil {
		return nil, a.getErr
	}
	if a.stored != nil {
		return a.stored, nil
	}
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

func baseSessionsForm() url.Values {
	return url.Values{
		"userSessionIdleTimeoutAmount":  {"3600"},
		"userSessionIdleTimeoutUnit":    {"seconds"},
		"userSessionMaxLifetimeAmount":  {"43200"},
		"userSessionMaxLifetimeUnit":    {"seconds"},
		"maxUserSessionsPerUser":        {"20"},
		"keepSignedIn":                  {"ask"},
		"keepSignedInIdleTimeoutAmount": {"7"},
		"keepSignedInIdleTimeoutUnit":   {"days"},
		"keepSignedInMaxLifetimeAmount": {"30"},
		"keepSignedInMaxLifetimeUnit":   {"days"},
	}
}

// The page shows the per-user session cap, the browser-restart choice, and all four durations in
// their largest exact whole unit through days (#564, #743, #1204 decision 4).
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
		UserSessionIdleTimeout:           duration.FieldValue{Amount: "2", Unit: duration.UnitHours},
		UserSessionMaxLifetime:           duration.FieldValue{Amount: "1", Unit: duration.UnitDays},
		MaxUserSessionsPerUser:           20,
		KeepSignedIn:                     "never",
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
		KeepSignedInIdleTimeout:          duration.FieldValue{Amount: "7", Unit: duration.UnitDays},
		KeepSignedInMaxLifetime:          duration.FieldValue{Amount: "30", Unit: duration.UnitDays},
	}, bind["settings"])
}

// Migrated settings (1,800s and 14,400s copied to both pairs by migration 000102) open cleanly as
// 30 minutes and 4 hours in both groups.
func TestHandleSessionsGet_OpensMigratedValuesInExactWholeUnits(t *testing.T) {
	httpHelper := handlersmocks.NewHTTPHelper(t)
	handlertest.RefuseInternalServerError(t, httpHelper)
	handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()

	apiClient := &sessionsAPI{stored: &api.SettingsSessionsResponse{
		UserSessionIdleTimeoutInSeconds:  1800,
		UserSessionMaxLifetimeInSeconds:  14400,
		MaxUserSessionsPerUser:           20,
		KeepSignedIn:                     "ask",
		KeepSignedInIdleTimeoutInSeconds: 1800,
		KeepSignedInMaxLifetimeInSeconds: 14400,
	}}
	req := handlertest.Request(http.MethodGet, "/admin/settings/sessions", handlertest.WithAccessToken())
	HandleSessionsGet(httpHelper, newSettingsTestStore(), apiClient).ServeHTTP(httptest.NewRecorder(), req)

	bind := handlertest.Bind(t, httpHelper)
	got := bind["settings"].(SettingsSessionGet)
	assert.Equal(t, duration.FieldValue{Amount: "30", Unit: duration.UnitMinutes}, got.UserSessionIdleTimeout)
	assert.Equal(t, duration.FieldValue{Amount: "4", Unit: duration.UnitHours}, got.UserSessionMaxLifetime)
	assert.Equal(t, duration.FieldValue{Amount: "30", Unit: duration.UnitMinutes}, got.KeepSignedInIdleTimeout)
	assert.Equal(t, duration.FieldValue{Amount: "4", Unit: duration.UnitHours}, got.KeepSignedInMaxLifetime)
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

			form := baseSessionsForm()
			form.Set("maxUserSessionsPerUser", entered.value)
			form.Set("keepSignedInIdleTimeoutAmount", " 7 ")

			req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
				handlertest.WithAccessToken(), handlertest.WithForm(form))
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

// A value that is not a whole number is refused in the console, at its field with group context,
// and nothing is sent: sent as 0, a lifetime would be refused as not greater than zero, and the
// cap would be off.
func TestHandleSessionsPost_RefusesAValueThatIsNotAWholeNumberAtItsField(t *testing.T) {
	testCases := []struct {
		name, field, message string
	}{
		{"userSessionIdleTimeoutAmount", "userSessionIdleTimeoutAmount", "Regular sessions: Enter a whole number using digits 0 to 9."},
		{"userSessionMaxLifetimeAmount", "userSessionMaxLifetimeAmount", "Regular sessions: Enter a whole number using digits 0 to 9."},
		{"maxUserSessionsPerUser", "maxUserSessionsPerUser", "Enter the maximum sessions per user as a whole number, from 0 to 1000."},
		{"keepSignedInIdleTimeoutAmount", "keepSignedInIdleTimeoutAmount", "Sessions for users who choose to stay signed in on this browser: Enter a whole number using digits 0 to 9."},
		{"keepSignedInMaxLifetimeAmount", "keepSignedInMaxLifetimeAmount", "Sessions for users who choose to stay signed in on this browser: Enter a whole number using digits 0 to 9."},
	}
	for _, tc := range testCases {
		for _, entered := range []string{"abc", ""} {
			t.Run(tc.name+" "+entered, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
				apiClient := &sessionsAPI{}
				form := baseSessionsForm()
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

// A refused save redraws the form with the cap and duration amount/unit pairs as entered, beside
// the auth server's refusal, which marks the field its code names.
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
			"userSessionIdleTimeoutAmount":  {"1"},
			"userSessionIdleTimeoutUnit":    {"hours"},
			"userSessionMaxLifetimeAmount":  {"12"},
			"userSessionMaxLifetimeUnit":    {"hours"},
			"maxUserSessionsPerUser":        {"1001"},
			"keepSignedIn":                  {"always"},
			"keepSignedInIdleTimeoutAmount": {"2"},
			"keepSignedInIdleTimeoutUnit":   {"days"},
			"keepSignedInMaxLifetimeAmount": {"2"},
			"keepSignedInMaxLifetimeUnit":   {"weeks"},
		}))
	HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	require.NotNil(t, bind)
	assert.Equal(t, refusal, bind["error"])
	assert.Equal(t, "maxUserSessionsPerUser", bind["errorField"], "the refusal's code names its field")
	assert.Equal(t, SettingsSessionPost{
		UserSessionIdleTimeout:  duration.FieldValue{Amount: "1", Unit: duration.UnitHours},
		UserSessionMaxLifetime:  duration.FieldValue{Amount: "12", Unit: duration.UnitHours},
		MaxUserSessionsPerUser:  "1001",
		KeepSignedIn:            "always",
		KeepSignedInIdleTimeout: duration.FieldValue{Amount: "2", Unit: duration.UnitDays},
		KeepSignedInMaxLifetime: duration.FieldValue{Amount: "2", Unit: duration.UnitWeeks},
	}, bind["settings"])
}

// The save sends the mode chosen, as its wire value, for each of the three radio buttons, and
// saves inactive kept-signed-in values in Always and Never too (#1204 decision 8).
func TestHandleSessionsPost_SendsTheKeepSignedInModeChosen(t *testing.T) {
	for _, mode := range []string{"always", "ask", "never"} {
		t.Run(mode, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			apiClient := &sessionsAPI{}

			form := baseSessionsForm()
			form.Set("keepSignedIn", mode)
			form.Set("keepSignedInIdleTimeoutAmount", "2")
			form.Set("keepSignedInIdleTimeoutUnit", "weeks")
			form.Set("keepSignedInMaxLifetimeAmount", "1")
			form.Set("keepSignedInMaxLifetimeUnit", "months")

			req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
				handlertest.WithAccessToken(), handlertest.WithForm(form))
			w := httptest.NewRecorder()
			HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

			assert.Equal(t, http.StatusFound, w.Code)
			require.NotNil(t, apiClient.sent)
			assert.Equal(t, mode, apiClient.sent.KeepSignedIn)
			require.NotNil(t, apiClient.sent.KeepSignedInIdleTimeoutInSeconds)
			assert.Equal(t, 1209600, *apiClient.sent.KeepSignedInIdleTimeoutInSeconds)
			require.NotNil(t, apiClient.sent.KeepSignedInMaxLifetimeInSeconds)
			assert.Equal(t, 2592000, *apiClient.sent.KeepSignedInMaxLifetimeInSeconds)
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

	form := baseSessionsForm()
	form.Del("keepSignedIn")
	req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
		handlertest.WithAccessToken(), handlertest.WithForm(form))
	HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

	require.NotNil(t, apiClient.sent)
	assert.Empty(t, apiClient.sent.KeepSignedIn, "no mode is chosen for the administrator")
	bind := handlertest.Bind(t, httpHelper)
	assert.Equal(t, refusal, bind["error"])
	assert.Equal(t, "keepSignedIn", bind["errorField"])
}

// Each Admin API duration refusal code maps to its own *Amount field with localized group-identified
// chosen-unit guidance without parsing the API's translated prose (#1107 decision 4, #1204
// decisions 7 and 8).
func TestHandleSessionsPost_MapsEachDurationRefusalToItsFieldWithChosenUnitGuidance(t *testing.T) {
	testCases := []struct {
		code    string
		field   string
		message string
	}{
		{
			"handler.settings_sessions.idle_timeout_not_positive",
			"userSessionIdleTimeoutAmount",
			"Regular sessions: Enter at least 1 hour (minimum: 1 second).",
		},
		{
			"handler.settings_sessions.idle_timeout_too_large",
			"userSessionIdleTimeoutAmount",
			"Regular sessions: Enter at most 44444 hours (maximum: 160000000 seconds).",
		},
		{
			"handler.settings_sessions.idle_timeout_above_max_lifetime",
			"userSessionIdleTimeoutAmount",
			"In Regular sessions, the idle timeout can't be longer than the maximum lifetime. Enter at most 24 hours.",
		},
		{
			"handler.settings_sessions.max_lifetime_not_positive",
			"userSessionMaxLifetimeAmount",
			"Regular sessions: Enter at least 1 day (minimum: 1 second).",
		},
		{
			"handler.settings_sessions.max_lifetime_too_large",
			"userSessionMaxLifetimeAmount",
			"Regular sessions: Enter at most 1851 days (maximum: 160000000 seconds).",
		},
		{
			"handler.settings_sessions.keep_signed_in_idle_timeout_required",
			"keepSignedInIdleTimeoutAmount",
			"Sessions for users who choose to stay signed in on this browser: Enter a whole number using digits 0 to 9.",
		},
		{
			"handler.settings_sessions.keep_signed_in_idle_timeout_not_positive",
			"keepSignedInIdleTimeoutAmount",
			"Sessions for users who choose to stay signed in on this browser: Enter at least 1 hour (minimum: 1 second).",
		},
		{
			"handler.settings_sessions.keep_signed_in_idle_timeout_too_large",
			"keepSignedInIdleTimeoutAmount",
			"Sessions for users who choose to stay signed in on this browser: Enter at most 44444 hours (maximum: 160000000 seconds).",
		},
		{
			"handler.settings_sessions.keep_signed_in_idle_timeout_above_max_lifetime",
			"keepSignedInIdleTimeoutAmount",
			"In Sessions for users who choose to stay signed in on this browser, the idle timeout can't be longer than the maximum lifetime. Enter at most 720 hours.",
		},
		{
			"handler.settings_sessions.keep_signed_in_idle_timeout_below_regular",
			"keepSignedInIdleTimeoutAmount",
			"In Sessions for users who choose to stay signed in on this browser, the idle timeout can't be shorter than the Regular sessions idle timeout. Enter at least 2 hours.",
		},
		{
			"handler.settings_sessions.keep_signed_in_max_lifetime_required",
			"keepSignedInMaxLifetimeAmount",
			"Sessions for users who choose to stay signed in on this browser: Enter a whole number using digits 0 to 9.",
		},
		{
			"handler.settings_sessions.keep_signed_in_max_lifetime_not_positive",
			"keepSignedInMaxLifetimeAmount",
			"Sessions for users who choose to stay signed in on this browser: Enter at least 1 day (minimum: 1 second).",
		},
		{
			"handler.settings_sessions.keep_signed_in_max_lifetime_too_large",
			"keepSignedInMaxLifetimeAmount",
			"Sessions for users who choose to stay signed in on this browser: Enter at most 1851 days (maximum: 160000000 seconds).",
		},
		{
			"handler.settings_sessions.keep_signed_in_max_lifetime_below_regular",
			"keepSignedInMaxLifetimeAmount",
			"In Sessions for users who choose to stay signed in on this browser, the maximum lifetime can't be shorter than the Regular sessions maximum lifetime. Enter at least 1 day.",
		},
	}
	for _, tc := range testCases {
		t.Run(tc.code, func(t *testing.T) {
			httpHelper := handlersmocks.NewHTTPHelper(t)
			handlertest.RefuseInternalServerError(t, httpHelper)
			handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
			apiClient := &sessionsAPI{updateErr: &apiclient.APIError{
				Code:       tc.code,
				Message:    "Unparsed server prose.",
				StatusCode: http.StatusBadRequest,
			}}

			req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
				handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
					"userSessionIdleTimeoutAmount":  {"2"},
					"userSessionIdleTimeoutUnit":    {"hours"},
					"userSessionMaxLifetimeAmount":  {"1"},
					"userSessionMaxLifetimeUnit":    {"days"},
					"maxUserSessionsPerUser":        {"20"},
					"keepSignedIn":                  {"ask"},
					"keepSignedInIdleTimeoutAmount": {"1"},
					"keepSignedInIdleTimeoutUnit":   {"hours"},
					"keepSignedInMaxLifetimeAmount": {"30"},
					"keepSignedInMaxLifetimeUnit":   {"days"},
				}))
			HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

			bind := handlertest.Bind(t, httpHelper)
			assert.Equal(t, tc.message, bind["error"])
			assert.Equal(t, tc.field, bind["errorField"])
		})
	}
}

// The session cap and keep-signed-in choice are read from the request body alone: query values
// cannot supply them when omitted or override what the body sent (#1204 decision 6).
func TestHandleSessionsPost_ReadsCapAndKeepSignedInFromBodyOnly(t *testing.T) {
	t.Run("query-only cap is ignored and refused as missing", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
		apiClient := &sessionsAPI{}
		form := baseSessionsForm()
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
		form := baseSessionsForm()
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
		form := baseSessionsForm()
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
		form := baseSessionsForm()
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
		form := baseSessionsForm()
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
// malformed signs, above-max and overflowing values are refused at their field with group context
// and chosen-unit guidance without calling the Admin API (#1204 decisions 7 and 8).
func TestHandleSessionsPost_EnforcesWholeNumberAndZeroRulesOnAllDurationFields(t *testing.T) {
	t.Run("accepts leading plus, leading zeros and surrounding whitespace on all four durations", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &sessionsAPI{}

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
			handlertest.WithAccessToken(), handlertest.WithForm(url.Values{
				"userSessionIdleTimeoutAmount":  {" +90 "},
				"userSessionIdleTimeoutUnit":    {"seconds"},
				"userSessionMaxLifetimeAmount":  {"002"},
				"userSessionMaxLifetimeUnit":    {"hours"},
				"maxUserSessionsPerUser":        {"20"},
				"keepSignedIn":                  {"ask"},
				"keepSignedInIdleTimeoutAmount": {"+001"},
				"keepSignedInIdleTimeoutUnit":   {"weeks"},
				"keepSignedInMaxLifetimeAmount": {" +61 "},
				"keepSignedInMaxLifetimeUnit":   {"months"},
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
		assert.Equal(t, 61*2592000, *apiClient.sent.KeepSignedInMaxLifetimeInSeconds)
	})

	fields := []struct {
		field       string
		unitField   string
		unit        string
		malformed   string
		notPositive string
		tooLarge    string
	}{
		{
			field:       "userSessionIdleTimeoutAmount",
			unitField:   "userSessionIdleTimeoutUnit",
			unit:        "seconds",
			malformed:   "Regular sessions: Enter a whole number using digits 0 to 9.",
			notPositive: "Regular sessions: Enter at least 1 second.",
			tooLarge:    "Regular sessions: Enter at most 160000000 seconds.",
		},
		{
			field:       "userSessionMaxLifetimeAmount",
			unitField:   "userSessionMaxLifetimeUnit",
			unit:        "seconds",
			malformed:   "Regular sessions: Enter a whole number using digits 0 to 9.",
			notPositive: "Regular sessions: Enter at least 1 second.",
			tooLarge:    "Regular sessions: Enter at most 160000000 seconds.",
		},
		{
			field:       "keepSignedInIdleTimeoutAmount",
			unitField:   "keepSignedInIdleTimeoutUnit",
			unit:        "months",
			malformed:   "Sessions for users who choose to stay signed in on this browser: Enter a whole number using digits 0 to 9.",
			notPositive: "Sessions for users who choose to stay signed in on this browser: Enter at least 1 month (minimum: 1 second).",
			tooLarge:    "Sessions for users who choose to stay signed in on this browser: Enter at most 61 months (maximum: 160000000 seconds).",
		},
		{
			field:       "keepSignedInMaxLifetimeAmount",
			unitField:   "keepSignedInMaxLifetimeUnit",
			unit:        "months",
			malformed:   "Sessions for users who choose to stay signed in on this browser: Enter a whole number using digits 0 to 9.",
			notPositive: "Sessions for users who choose to stay signed in on this browser: Enter at least 1 month (minimum: 1 second).",
			tooLarge:    "Sessions for users who choose to stay signed in on this browser: Enter at most 61 months (maximum: 160000000 seconds).",
		},
	}

	for _, f := range fields {
		aboveMaxVal := "160000001"
		if f.unit == "months" {
			aboveMaxVal = "62"
		}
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
			{"above max", aboveMaxVal, f.tooLarge},
			{"overflow", "999999999999999999999", f.tooLarge},
		} {
			t.Run(f.field+"/"+tc.name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
				apiClient := &sessionsAPI{}
				form := baseSessionsForm()
				form.Set(f.field, tc.entered)
				form.Set(f.unitField, f.unit)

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

// Slice 6: exact amount+unit form transport, structurally unusable refusal with stored redraw,
// group-identified standalone errors, and chosen-unit API refusal mapping (#1204 decisions 4, 6-8).
func TestHandleSessionsPost_ExactUnitsUnusableFormsAndGroupRefusals(t *testing.T) {
	validForm := func() url.Values {
		return url.Values{
			"userSessionIdleTimeoutAmount":  {"2"},
			"userSessionIdleTimeoutUnit":    {"hours"},
			"userSessionMaxLifetimeAmount":  {"1"},
			"userSessionMaxLifetimeUnit":    {"days"},
			"maxUserSessionsPerUser":        {"20"},
			"keepSignedIn":                  {"ask"},
			"keepSignedInIdleTimeoutAmount": {"1"},
			"keepSignedInIdleTimeoutUnit":   {"weeks"},
			"keepSignedInMaxLifetimeAmount": {"1"},
			"keepSignedInMaxLifetimeUnit":   {"months"},
		}
	}

	t.Run("converts all six units to exact seconds and preserves independent mapping", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		apiClient := &sessionsAPI{}

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
			handlertest.WithAccessToken(), handlertest.WithForm(validForm()))
		w := httptest.NewRecorder()
		HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(w, req)

		assert.Equal(t, http.StatusFound, w.Code)
		require.NotNil(t, apiClient.sent)
		assert.Equal(t, 7200, apiClient.sent.UserSessionIdleTimeoutInSeconds)
		assert.Equal(t, 86400, apiClient.sent.UserSessionMaxLifetimeInSeconds)
		require.NotNil(t, apiClient.sent.KeepSignedInIdleTimeoutInSeconds)
		assert.Equal(t, 604800, *apiClient.sent.KeepSignedInIdleTimeoutInSeconds)
		require.NotNil(t, apiClient.sent.KeepSignedInMaxLifetimeInSeconds)
		assert.Equal(t, 2592000, *apiClient.sent.KeepSignedInMaxLifetimeInSeconds)
	})

	t.Run("structurally unusable submission writes nothing and redraws stored settings with review notice", func(t *testing.T) {
		unusable := map[string]struct {
			path string
			form url.Values
		}{
			"legacy seconds keys": {
				path: "/admin/settings/sessions",
				form: url.Values{
					"userSessionIdleTimeoutInSeconds":  {"7200"},
					"userSessionMaxLifetimeInSeconds":  {"86400"},
					"maxUserSessionsPerUser":           {"20"},
					"keepSignedIn":                     {"ask"},
					"keepSignedInIdleTimeoutInSeconds": {"604800"},
					"keepSignedInMaxLifetimeInSeconds": {"2592000"},
				},
			},
			"mixed legacy and new": {
				path: "/admin/settings/sessions",
				form: func() url.Values {
					f := validForm()
					f.Set("userSessionIdleTimeoutInSeconds", "7200")
					return f
				}(),
			},
			"missing unit": {
				path: "/admin/settings/sessions",
				form: func() url.Values {
					f := validForm()
					f.Del("keepSignedInMaxLifetimeUnit")
					return f
				}(),
			},
			"duplicate unit": {
				path: "/admin/settings/sessions",
				form: func() url.Values {
					f := validForm()
					f.Add("userSessionIdleTimeoutUnit", "minutes")
					return f
				}(),
			},
			"invalid unit": {
				path: "/admin/settings/sessions",
				form: func() url.Values {
					f := validForm()
					f.Set("userSessionMaxLifetimeUnit", "years")
					return f
				}(),
			},
			"unknown key": {
				path: "/admin/settings/sessions",
				form: func() url.Values {
					f := validForm()
					f.Set("extraField", "1")
					return f
				}(),
			},
			"query-only duration parts": {
				path: "/admin/settings/sessions?userSessionIdleTimeoutAmount=2&userSessionIdleTimeoutUnit=hours",
				form: func() url.Values {
					f := validForm()
					f.Del("userSessionIdleTimeoutAmount")
					f.Del("userSessionIdleTimeoutUnit")
					return f
				}(),
			},
		}
		for name, tc := range unusable {
			t.Run(name, func(t *testing.T) {
				httpHelper := handlersmocks.NewHTTPHelper(t)
				handlertest.RefuseInternalServerError(t, httpHelper)
				handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
				apiClient := &sessionsAPI{}

				req := handlertest.Request(http.MethodPost, tc.path,
					handlertest.WithAccessToken(), handlertest.WithForm(tc.form))
				HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

				assert.Nil(t, apiClient.sent, "no write on unusable form")
				bind := handlertest.Bind(t, httpHelper)
				assert.Equal(t, "This page is out of date or incomplete. Nothing was saved: review the current settings and reapply your changes.", bind["error"])
				assert.Empty(t, bind["errorField"])
				_, isGet := bind["settings"].(SettingsSessionGet)
				assert.True(t, isGet, "redraws stored settings")
			})
		}
	})

	t.Run("cross-field API refusal on inactive field in Always identifies the group and gives chosen-unit guidance", func(t *testing.T) {
		httpHelper := handlersmocks.NewHTTPHelper(t)
		handlertest.RefuseInternalServerError(t, httpHelper)
		handlertest.ExpectRender(httpHelper, mock.Anything, "/admin_settings_sessions.html").Once()
		apiClient := &sessionsAPI{updateErr: &apiclient.APIError{
			Code:       "handler.settings_sessions.keep_signed_in_idle_timeout_below_regular",
			Message:    "Translated prose from server that must not be parsed.",
			StatusCode: http.StatusBadRequest,
		}}
		form := validForm()
		form.Set("keepSignedIn", "always")
		form.Set("keepSignedInIdleTimeoutAmount", "1")
		form.Set("keepSignedInIdleTimeoutUnit", "hours")

		req := handlertest.Request(http.MethodPost, "/admin/settings/sessions",
			handlertest.WithAccessToken(), handlertest.WithForm(form))
		HandleSessionsPost(httpHelper, newSettingsTestStore(), apiClient, nil, consoleBaseURL).ServeHTTP(httptest.NewRecorder(), req)

		bind := handlertest.Bind(t, httpHelper)
		assert.Equal(t, "keepSignedInIdleTimeoutAmount", bind["errorField"])
		assert.Equal(t, "In Sessions for users who choose to stay signed in on this browser, the idle timeout can't be shorter than the Regular sessions idle timeout. Enter at least 2 hours.", bind["error"])
		assert.Equal(t, "always", bind["settings"].(SettingsSessionPost).KeepSignedIn)
	})
}
