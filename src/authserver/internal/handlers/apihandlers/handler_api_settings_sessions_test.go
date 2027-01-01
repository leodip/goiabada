package apihandlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// storedSessionsSettings is the settings row each case starts from: distinct values, so a response
// or an event naming the wrong field shows.
func storedSessionsSettings() *record.Settings {
	return &record.Settings{
		UserSessionIdleTimeoutInSeconds:  7200,
		UserSessionMaxLifetimeInSeconds:  86400,
		MaxUserSessionsPerUser:           20,
		KeepSignedIn:                     record.KeepSignedInNever,
		KeepSignedInIdleTimeoutInSeconds: 604800,
		KeepSignedInMaxLifetimeInSeconds: 2592000,
	}
}

func serveSessionsPut(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/sessions", strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), storedSessionsSettings()))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": grantCaller})
	rr := httptest.NewRecorder()
	HandleSettingsSessionsPut(database, auditLogger).ServeHTTP(rr, r)
	return rr
}

// The GET answers the per-user session cap beside the two lifetimes (#564 decision 6), and whether
// users stay signed in after the browser closes (#743 decision 4).
func TestSettingsSessionsGet_AnswersTheCapAndKeepSignedInBesideTheLifetimes(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/sessions", nil)
	r = r.WithContext(reqctx.WithSettings(r.Context(), storedSessionsSettings()))
	rr := httptest.NewRecorder()

	HandleSettingsSessionsGet().ServeHTTP(rr, r)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.JSONEq(t, `{
		"userSessionIdleTimeoutInSeconds": 7200,
		"userSessionMaxLifetimeInSeconds": 86400,
		"maxUserSessionsPerUser": 20,
		"keepSignedIn": "never",
		"keepSignedInIdleTimeoutInSeconds": 604800,
		"keepSignedInMaxLifetimeInSeconds": 2592000
	}`, rr.Body.String())
}

// The PUT requires both kept lifetimes, each above 0 and at most 160,000,000, kept idle no longer
// than kept max, and neither shorter than its regular counterpart (#1107 decision 4). Nothing is
// saved and nothing is audited; the strict mocks are the assertion.
func TestSettingsSessionsPut_RefusesMissingOrInvalidKeptLifetimes(t *testing.T) {
	const base = `"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":7200,"maxUserSessionsPerUser":20,"keepSignedIn":"ask"`
	testCases := []struct {
		name    string
		body    string
		code    string
		message string
	}{
		{
			name:    "kept idle absent",
			body:    `{` + base + `,"keepSignedInMaxLifetimeInSeconds":86400}`,
			code:    "handler.settings_sessions.keep_signed_in_idle_timeout_required",
			message: "Enter the idle timeout when kept signed in.",
		},
		{
			name:    "kept idle null",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":null,"keepSignedInMaxLifetimeInSeconds":86400}`,
			code:    "handler.settings_sessions.keep_signed_in_idle_timeout_required",
			message: "Enter the idle timeout when kept signed in.",
		},
		{
			name:    "kept max absent",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":7200}`,
			code:    "handler.settings_sessions.keep_signed_in_max_lifetime_required",
			message: "Enter the maximum lifetime when kept signed in.",
		},
		{
			name:    "kept max null",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":7200,"keepSignedInMaxLifetimeInSeconds":null}`,
			code:    "handler.settings_sessions.keep_signed_in_max_lifetime_required",
			message: "Enter the maximum lifetime when kept signed in.",
		},
		{
			name:    "kept idle zero",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":0,"keepSignedInMaxLifetimeInSeconds":86400}`,
			code:    "handler.settings_sessions.keep_signed_in_idle_timeout_not_positive",
			message: "The idle timeout when kept signed in must be greater than zero.",
		},
		{
			name:    "kept idle negative",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":-1,"keepSignedInMaxLifetimeInSeconds":86400}`,
			code:    "handler.settings_sessions.keep_signed_in_idle_timeout_not_positive",
			message: "The idle timeout when kept signed in must be greater than zero.",
		},
		{
			name:    "kept max zero",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":3600,"keepSignedInMaxLifetimeInSeconds":0}`,
			code:    "handler.settings_sessions.keep_signed_in_max_lifetime_not_positive",
			message: "The maximum lifetime when kept signed in must be greater than zero.",
		},
		{
			name:    "kept max negative",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":3600,"keepSignedInMaxLifetimeInSeconds":-5}`,
			code:    "handler.settings_sessions.keep_signed_in_max_lifetime_not_positive",
			message: "The maximum lifetime when kept signed in must be greater than zero.",
		},
		{
			name:    "kept idle too large",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":160000001,"keepSignedInMaxLifetimeInSeconds":160000001}`,
			code:    "handler.settings_sessions.keep_signed_in_idle_timeout_too_large",
			message: "The idle timeout when kept signed in can't be more than 160000000 seconds.",
		},
		{
			name:    "kept max too large",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":7200,"keepSignedInMaxLifetimeInSeconds":160000001}`,
			code:    "handler.settings_sessions.keep_signed_in_max_lifetime_too_large",
			message: "The maximum lifetime when kept signed in can't be more than 160000000 seconds.",
		},
		{
			name:    "kept idle above kept max",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":90000,"keepSignedInMaxLifetimeInSeconds":86400}`,
			code:    "handler.settings_sessions.keep_signed_in_idle_timeout_above_max_lifetime",
			message: "The idle timeout when kept signed in can't be longer than the maximum lifetime when kept signed in.",
		},
		{
			name:    "kept idle below regular idle",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":3599,"keepSignedInMaxLifetimeInSeconds":86400}`,
			code:    "handler.settings_sessions.keep_signed_in_idle_timeout_below_regular",
			message: "The idle timeout when kept signed in can't be shorter than the idle timeout.",
		},
		{
			name:    "kept max below regular max",
			body:    `{` + base + `,"keepSignedInIdleTimeoutInSeconds":3600,"keepSignedInMaxLifetimeInSeconds":7199}`,
			code:    "handler.settings_sessions.keep_signed_in_max_lifetime_below_regular",
			message: "The maximum lifetime when kept signed in can't be shorter than the maximum lifetime.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := serveSessionsPut(database, auditLogger, tc.body)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var refusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
			assert.Equal(t, tc.code, refusal.ErrorCode)
			assert.Equal(t, tc.message, refusal.ErrorDescription)
		})
	}
}

// The PUT requires the cap. Absent and null are both refused, where reading either as 0 would turn
// the cap off for a caller that does not know the field, and so is a value outside 0 to 1000.
// Nothing is saved and nothing is audited (#564 decision 6). The strict mocks are the assertion.
func TestSettingsSessionsPut_RefusesAMissingOrOutOfRangeCap(t *testing.T) {
	testCases := []struct {
		name    string
		body    string
		code    string
		message string
	}{
		{
			name:    "absent",
			body:    `{"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":7200,"keepSignedIn":"ask"}`,
			code:    "handler.settings_sessions.max_sessions_per_user_required",
			message: "Enter the maximum sessions per user.",
		},
		{
			name:    "null",
			body:    `{"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":7200,"maxUserSessionsPerUser":null,"keepSignedIn":"ask"}`,
			code:    "handler.settings_sessions.max_sessions_per_user_required",
			message: "Enter the maximum sessions per user.",
		},
		{
			name:    "below 0",
			body:    `{"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":7200,"maxUserSessionsPerUser":-1,"keepSignedIn":"ask","keepSignedInIdleTimeoutInSeconds":604800,"keepSignedInMaxLifetimeInSeconds":2592000}`,
			code:    "handler.settings_sessions.max_sessions_per_user_out_of_range",
			message: "The maximum sessions per user must be between 0 and 1000.",
		},
		{
			name:    "above 1000",
			body:    `{"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":7200,"maxUserSessionsPerUser":1001,"keepSignedIn":"ask","keepSignedInIdleTimeoutInSeconds":604800,"keepSignedInMaxLifetimeInSeconds":2592000}`,
			code:    "handler.settings_sessions.max_sessions_per_user_out_of_range",
			message: "The maximum sessions per user must be between 0 and 1000.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := serveSessionsPut(database, auditLogger, tc.body)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var refusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
			assert.Equal(t, tc.code, refusal.ErrorCode)
			assert.Equal(t, tc.message, refusal.ErrorDescription)
		})
	}
}

// Both ends of the range are accepted, 0, no limit, and 1000, and so is 1, one session per user. Each is saved and answered as given.
func TestSettingsSessionsPut_SavesACapAtEitherEndOfTheRange(t *testing.T) {
	for _, value := range []int{0, 1, 1000} {
		t.Run(strconv.Itoa(value), func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			var saved record.Settings
			expectSettingsSave(database)
			database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).
				Run(func(args mock.Arguments) { saved = *args.Get(2).(*record.Settings) }).
				Return(nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedSessionsSettings, mock.Anything).Return().Once()

			body, err := json.Marshal(map[string]any{
				"userSessionIdleTimeoutInSeconds":  3600,
				"userSessionMaxLifetimeInSeconds":  7200,
				"maxUserSessionsPerUser":           value,
				"keepSignedIn":                     "ask",
				"keepSignedInIdleTimeoutInSeconds": 604800,
				"keepSignedInMaxLifetimeInSeconds": 2592000,
			})
			require.NoError(t, err)
			rr := serveSessionsPut(database, auditLogger, string(body))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, value, saved.MaxUserSessionsPerUser)
			var answered api.SettingsSessionsResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answered))
			assert.Equal(t, value, answered.MaxUserSessionsPerUser)
		})
	}
}

// updated_sessions_settings records who saved, each of the six values before the save under old
// and each after it under new, in the shape updated_tokens_settings uses (#564 decision 10, #743,
// #1107 decision 4).
func TestSettingsSessionsPut_TheEventRecordsTheCallerAndEachValueBeforeAndAfter(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	var saved record.Settings
	expectSettingsSave(database)
	database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).
		Run(func(args mock.Arguments) { saved = *args.Get(2).(*record.Settings) }).
		Return(nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedSessionsSettings, map[string]interface{}{
		"logged_in_user": grantCaller,
		"old": map[string]interface{}{
			"user_session_idle_timeout_in_seconds":   7200,
			"user_session_max_lifetime_in_seconds":   86400,
			"max_user_sessions_per_user":             20,
			"keep_signed_in":                         "never",
			"keep_signed_in_idle_timeout_in_seconds": 604800,
			"keep_signed_in_max_lifetime_in_seconds": 2592000,
		},
		"new": map[string]interface{}{
			"user_session_idle_timeout_in_seconds":   3600,
			"user_session_max_lifetime_in_seconds":   43200,
			"max_user_sessions_per_user":             5,
			"keep_signed_in":                         "always",
			"keep_signed_in_idle_timeout_in_seconds": 172800,
			"keep_signed_in_max_lifetime_in_seconds": 1209600,
		},
	}).Return().Once()

	rr := serveSessionsPut(database, auditLogger, `{
		"userSessionIdleTimeoutInSeconds": 3600,
		"userSessionMaxLifetimeInSeconds": 43200,
		"maxUserSessionsPerUser": 5,
		"keepSignedIn": "always",
		"keepSignedInIdleTimeoutInSeconds": 172800,
		"keepSignedInMaxLifetimeInSeconds": 1209600
	}`)

	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, 3600, saved.UserSessionIdleTimeoutInSeconds)
	assert.Equal(t, 43200, saved.UserSessionMaxLifetimeInSeconds)
	assert.Equal(t, 5, saved.MaxUserSessionsPerUser)
	assert.Equal(t, record.KeepSignedInAlways, saved.KeepSignedIn)
	assert.Equal(t, 172800, saved.KeepSignedInIdleTimeoutInSeconds)
	assert.Equal(t, 1209600, saved.KeepSignedInMaxLifetimeInSeconds)
	assert.JSONEq(t, `{
		"userSessionIdleTimeoutInSeconds": 3600,
		"userSessionMaxLifetimeInSeconds": 43200,
		"maxUserSessionsPerUser": 5,
		"keepSignedIn": "always",
		"keepSignedInIdleTimeoutInSeconds": 172800,
		"keepSignedInMaxLifetimeInSeconds": 1209600
	}`, rr.Body.String())
	auditLogger.AssertNumberOfCalls(t, "Log", 1)
}

// The PUT requires keepSignedIn, one of always, ask and never. Absent, null, empty and any other
// value are refused, nothing saved and nothing audited: a caller that does not know the field must
// not choose for the deployment by omission (#743 decision 4). The strict mocks are the assertion.
func TestSettingsSessionsPut_RefusesAMissingOrUnknownKeepSignedIn(t *testing.T) {
	const lifetimesAndCap = `"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":7200,"maxUserSessionsPerUser":20,"keepSignedInIdleTimeoutInSeconds":604800,"keepSignedInMaxLifetimeInSeconds":2592000`
	required := struct{ code, message string }{
		"handler.settings_sessions.keep_signed_in_required",
		"Choose whether users stay signed in after the browser closes.",
	}
	invalid := struct{ code, message string }{
		"handler.settings_sessions.keep_signed_in_invalid",
		"Keep users signed in after the browser closes must be always, ask or never.",
	}
	testCases := []struct {
		name          string
		body          string
		code, message string
	}{
		{"absent", `{` + lifetimesAndCap + `}`, required.code, required.message},
		{"null", `{` + lifetimesAndCap + `,"keepSignedIn":null}`, required.code, required.message},
		{"empty", `{` + lifetimesAndCap + `,"keepSignedIn":""}`, required.code, required.message},
		{"another value", `{` + lifetimesAndCap + `,"keepSignedIn":"sometimes"}`, invalid.code, invalid.message},
		{"a mode in another case", `{` + lifetimesAndCap + `,"keepSignedIn":"Always"}`, invalid.code, invalid.message},
		{"a mode's console label", `{` + lifetimesAndCap + `,"keepSignedIn":"Let each user choose"}`, invalid.code, invalid.message},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := serveSessionsPut(database, auditLogger, tc.body)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var refusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
			assert.Equal(t, tc.code, refusal.ErrorCode)
			assert.Equal(t, tc.message, refusal.ErrorDescription)
		})
	}
}

// Each of the three modes is saved and answered as given.
func TestSettingsSessionsPut_SavesEachKeepSignedInMode(t *testing.T) {
	for _, mode := range []record.KeepSignedIn{"always", "ask", "never"} {
		t.Run(string(mode), func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			var saved record.Settings
			expectSettingsSave(database)
			database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).
				Run(func(args mock.Arguments) { saved = *args.Get(2).(*record.Settings) }).
				Return(nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedSessionsSettings, mock.Anything).Return().Once()

			rr := serveSessionsPut(database, auditLogger, `{"userSessionIdleTimeoutInSeconds":3600,`+
				`"userSessionMaxLifetimeInSeconds":7200,"maxUserSessionsPerUser":20,"keepSignedIn":"`+string(mode)+`",`+
				`"keepSignedInIdleTimeoutInSeconds":604800,"keepSignedInMaxLifetimeInSeconds":2592000}`)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, mode, saved.KeepSignedIn)
			var answered api.SettingsSessionsResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answered))
			assert.Equal(t, string(mode), answered.KeepSignedIn)
		})
	}
}

// Boundary kept lifetimes are accepted: equal to the regular lifetimes, equal to each other, and
// at the 160,000,000-second ceiling.
func TestSettingsSessionsPut_SavesKeptLifetimesAtBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		keepIdle int
		keepMax  int
	}{
		{"equal to regular", 3600, 7200},
		{"equal to each other", 86400, 86400},
		{"at ceiling", 160000000, 160000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			var saved record.Settings
			expectSettingsSave(database)
			database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).
				Run(func(args mock.Arguments) { saved = *args.Get(2).(*record.Settings) }).
				Return(nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedSessionsSettings, mock.Anything).Return().Once()

			body, err := json.Marshal(map[string]any{
				"userSessionIdleTimeoutInSeconds":  3600,
				"userSessionMaxLifetimeInSeconds":  7200,
				"maxUserSessionsPerUser":           20,
				"keepSignedIn":                     "ask",
				"keepSignedInIdleTimeoutInSeconds": tc.keepIdle,
				"keepSignedInMaxLifetimeInSeconds": tc.keepMax,
			})
			require.NoError(t, err)
			rr := serveSessionsPut(database, auditLogger, string(body))

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, tc.keepIdle, saved.KeepSignedInIdleTimeoutInSeconds)
			assert.Equal(t, tc.keepMax, saved.KeepSignedInMaxLifetimeInSeconds)
			var answered api.SettingsSessionsResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &answered))
			assert.Equal(t, tc.keepIdle, answered.KeepSignedInIdleTimeoutInSeconds)
			assert.Equal(t, tc.keepMax, answered.KeepSignedInMaxLifetimeInSeconds)
		})
	}
}

// Regular session duration bounds are 1..160,000,000 seconds with idle <= max, checked in their
// existing order (#1204 decision 2).
func TestSettingsSessionsPut_RegularDurationBoundaries(t *testing.T) {
	t.Run("accepted boundaries", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			idle int
			max  int
		}{
			{"minimum 1 second", 1, 1},
			{"maximum 160000000 seconds", 160000000, 160000000},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				var saved record.Settings
				expectSettingsSave(database)
				database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).
					Run(func(args mock.Arguments) { saved = *args.Get(2).(*record.Settings) }).
					Return(nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventUpdatedSessionsSettings, mock.Anything).Return().Once()

				body, err := json.Marshal(map[string]any{
					"userSessionIdleTimeoutInSeconds":  tc.idle,
					"userSessionMaxLifetimeInSeconds":  tc.max,
					"maxUserSessionsPerUser":           20,
					"keepSignedIn":                     "ask",
					"keepSignedInIdleTimeoutInSeconds": tc.idle,
					"keepSignedInMaxLifetimeInSeconds": tc.max,
				})
				require.NoError(t, err)
				rr := serveSessionsPut(database, auditLogger, string(body))

				require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
				assert.Equal(t, tc.idle, saved.UserSessionIdleTimeoutInSeconds)
				assert.Equal(t, tc.max, saved.UserSessionMaxLifetimeInSeconds)
			})
		}
	})

	t.Run("refused boundaries and validation order", func(t *testing.T) {
		const tail = `"maxUserSessionsPerUser":20,"keepSignedIn":"ask","keepSignedInIdleTimeoutInSeconds":604800,"keepSignedInMaxLifetimeInSeconds":2592000`
		for _, tc := range []struct {
			name    string
			body    string
			code    string
			message string
		}{
			{
				name:    "idle zero",
				body:    `{"userSessionIdleTimeoutInSeconds":0,"userSessionMaxLifetimeInSeconds":86400,` + tail + `}`,
				code:    "handler.settings_sessions.idle_timeout_not_positive",
				message: "The idle timeout must be greater than zero.",
			},
			{
				name:    "max zero",
				body:    `{"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":0,` + tail + `}`,
				code:    "handler.settings_sessions.max_lifetime_not_positive",
				message: "The maximum lifetime must be greater than zero.",
			},
			{
				name:    "idle above ceiling",
				body:    `{"userSessionIdleTimeoutInSeconds":160000001,"userSessionMaxLifetimeInSeconds":160000001,` + tail + `}`,
				code:    "handler.settings_sessions.idle_timeout_too_large",
				message: "The idle timeout can't be more than 160000000 seconds.",
			},
			{
				name:    "max above ceiling",
				body:    `{"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":160000001,` + tail + `}`,
				code:    "handler.settings_sessions.max_lifetime_too_large",
				message: "The maximum lifetime can't be more than 160000000 seconds.",
			},
			{
				name:    "idle above max",
				body:    `{"userSessionIdleTimeoutInSeconds":86401,"userSessionMaxLifetimeInSeconds":86400,` + tail + `}`,
				code:    "handler.settings_sessions.idle_timeout_above_max_lifetime",
				message: "The idle timeout can't be longer than the maximum lifetime.",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)

				rr := serveSessionsPut(database, auditLogger, tc.body)

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var refusal api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
				assert.Equal(t, tc.code, refusal.ErrorCode)
				assert.Equal(t, tc.message, refusal.ErrorDescription)
			})
		}
	})
}
