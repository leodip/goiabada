package apihandlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func storedRememberBrowserSettings() *record.Settings {
	return &record.Settings{
		ID:                          1,
		RememberBrowserEnabled:      true,
		RememberBrowserLifetimeDays: 30,
	}
}

func serveRememberBrowserPut(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	return serveRememberBrowserPutWithLang(database, auditLogger, body, "")
}

func serveRememberBrowserPutWithLang(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body, acceptLanguage string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/remember-browser", strings.NewReader(body))
	r = r.WithContext(reqctx.WithSettings(r.Context(), storedRememberBrowserSettings()))
	r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": grantCaller})
	if acceptLanguage != "" {
		r = inRequestLanguage(r, acceptLanguage)
	}
	rr := httptest.NewRecorder()
	HandleSettingsRememberBrowserPut(database, auditLogger).ServeHTTP(rr, r)
	return rr
}

func TestSettingsRememberBrowserGet_AnswersStoredPolicy(t *testing.T) {
	for _, tc := range []struct {
		name         string
		enabled      bool
		lifetimeDays int
		wantJSON     string
	}{
		{
			name:         "enabled with 30 days",
			enabled:      true,
			lifetimeDays: 30,
			wantJSON:     `{"enabled": true, "lifetimeDays": 30}`,
		},
		{
			name:         "disabled with 14 days",
			enabled:      false,
			lifetimeDays: 14,
			wantJSON:     `{"enabled": false, "lifetimeDays": 14}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/remember-browser", nil)
			r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{
				ID:                          1,
				RememberBrowserEnabled:      tc.enabled,
				RememberBrowserLifetimeDays: tc.lifetimeDays,
			}))
			rr := httptest.NewRecorder()

			HandleSettingsRememberBrowserGet().ServeHTTP(rr, r)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.JSONEq(t, tc.wantJSON, rr.Body.String())
		})
	}
}

func TestSettingsRememberBrowserGet_MissingSettingsAnswers500(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/remember-browser", nil)
	rr := httptest.NewRecorder()

	HandleSettingsRememberBrowserGet().ServeHTTP(rr, r)

	assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
}

// PUT requires both enabled and lifetimeDays, and accepts 1..90 inclusive whether enabled is true
// or false. Explicit false is preserved, and unchanged saves still write and audit once.
func TestSettingsRememberBrowserPut_SavesBoundariesExplicitFalseAndUnchanged(t *testing.T) {
	testCases := []struct {
		name         string
		body         string
		wantEnabled  bool
		wantLifetime int
		wantJSON     string
	}{
		{
			name:         "enabled at lower boundary 1",
			body:         `{"enabled":true,"lifetimeDays":1}`,
			wantEnabled:  true,
			wantLifetime: 1,
			wantJSON:     `{"enabled":true,"lifetimeDays":1}`,
		},
		{
			name:         "enabled at upper boundary 90",
			body:         `{"enabled":true,"lifetimeDays":90}`,
			wantEnabled:  true,
			wantLifetime: 90,
			wantJSON:     `{"enabled":true,"lifetimeDays":90}`,
		},
		{
			name:         "explicit false at lower boundary 1",
			body:         `{"enabled":false,"lifetimeDays":1}`,
			wantEnabled:  false,
			wantLifetime: 1,
			wantJSON:     `{"enabled":false,"lifetimeDays":1}`,
		},
		{
			name:         "explicit false with 30 days",
			body:         `{"enabled":false,"lifetimeDays":30}`,
			wantEnabled:  false,
			wantLifetime: 30,
			wantJSON:     `{"enabled":false,"lifetimeDays":30}`,
		},
		{
			name:         "explicit false at upper boundary 90",
			body:         `{"enabled":false,"lifetimeDays":90}`,
			wantEnabled:  false,
			wantLifetime: 90,
			wantJSON:     `{"enabled":false,"lifetimeDays":90}`,
		},
		{
			name:         "unchanged save still commits and audits once",
			body:         `{"enabled":true,"lifetimeDays":30}`,
			wantEnabled:  true,
			wantLifetime: 30,
			wantJSON:     `{"enabled":true,"lifetimeDays":30}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			var saved record.Settings
			expectSettingsSave(database)
			database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).
				Run(func(args mock.Arguments) { saved = *args.Get(2).(*record.Settings) }).
				Return(nil).Once()
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedRememberBrowserSettings, map[string]interface{}{
				"logged_in_user": grantCaller,
				"old": map[string]interface{}{
					"enabled":       true,
					"lifetime_days": 30,
				},
				"new": map[string]interface{}{
					"enabled":       tc.wantEnabled,
					"lifetime_days": tc.wantLifetime,
				},
			}).Return().Once()

			rr := serveRememberBrowserPut(database, auditLogger, tc.body)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, tc.wantEnabled, saved.RememberBrowserEnabled)
			assert.Equal(t, tc.wantLifetime, saved.RememberBrowserLifetimeDays)
			assert.JSONEq(t, tc.wantJSON, rr.Body.String())
			auditLogger.AssertNumberOfCalls(t, "Log", 1)
		})
	}
}

// Missing or null fields and out-of-range lifetimes (including when disabled) get localized
// field-specific 400 responses, write nothing, and emit no audit event.
func TestSettingsRememberBrowserPut_RefusesMissingNullAndOutOfRangeValues(t *testing.T) {
	testCases := []struct {
		name    string
		body    string
		code    string
		message string
	}{
		{
			name:    "empty object",
			body:    `{}`,
			code:    "handler.settings_remember_browser.enabled_required",
			message: "Choose whether to allow remembering a browser.",
		},
		{
			name:    "enabled absent",
			body:    `{"lifetimeDays":30}`,
			code:    "handler.settings_remember_browser.enabled_required",
			message: "Choose whether to allow remembering a browser.",
		},
		{
			name:    "enabled null",
			body:    `{"enabled":null,"lifetimeDays":30}`,
			code:    "handler.settings_remember_browser.enabled_required",
			message: "Choose whether to allow remembering a browser.",
		},
		{
			name:    "lifetimeDays absent when enabled",
			body:    `{"enabled":true}`,
			code:    "handler.settings_remember_browser.lifetime_days_required",
			message: "Enter how many days a browser stays remembered.",
		},
		{
			name:    "lifetimeDays absent when disabled",
			body:    `{"enabled":false}`,
			code:    "handler.settings_remember_browser.lifetime_days_required",
			message: "Enter how many days a browser stays remembered.",
		},
		{
			name:    "lifetimeDays null when enabled",
			body:    `{"enabled":true,"lifetimeDays":null}`,
			code:    "handler.settings_remember_browser.lifetime_days_required",
			message: "Enter how many days a browser stays remembered.",
		},
		{
			name:    "lifetimeDays null when disabled",
			body:    `{"enabled":false,"lifetimeDays":null}`,
			code:    "handler.settings_remember_browser.lifetime_days_required",
			message: "Enter how many days a browser stays remembered.",
		},
		{
			name:    "lifetimeDays zero when enabled",
			body:    `{"enabled":true,"lifetimeDays":0}`,
			code:    "handler.settings_remember_browser.lifetime_days_out_of_range",
			message: "The remembered-browser lifetime must be between 1 and 90 days.",
		},
		{
			name:    "lifetimeDays zero when disabled",
			body:    `{"enabled":false,"lifetimeDays":0}`,
			code:    "handler.settings_remember_browser.lifetime_days_out_of_range",
			message: "The remembered-browser lifetime must be between 1 and 90 days.",
		},
		{
			name:    "lifetimeDays negative when enabled",
			body:    `{"enabled":true,"lifetimeDays":-7}`,
			code:    "handler.settings_remember_browser.lifetime_days_out_of_range",
			message: "The remembered-browser lifetime must be between 1 and 90 days.",
		},
		{
			name:    "lifetimeDays negative when disabled",
			body:    `{"enabled":false,"lifetimeDays":-1}`,
			code:    "handler.settings_remember_browser.lifetime_days_out_of_range",
			message: "The remembered-browser lifetime must be between 1 and 90 days.",
		},
		{
			name:    "lifetimeDays 91 when enabled",
			body:    `{"enabled":true,"lifetimeDays":91}`,
			code:    "handler.settings_remember_browser.lifetime_days_out_of_range",
			message: "The remembered-browser lifetime must be between 1 and 90 days.",
		},
		{
			name:    "lifetimeDays 91 when disabled",
			body:    `{"enabled":false,"lifetimeDays":91}`,
			code:    "handler.settings_remember_browser.lifetime_days_out_of_range",
			message: "The remembered-browser lifetime must be between 1 and 90 days.",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := serveRememberBrowserPut(database, auditLogger, tc.body)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var refusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
			assert.Equal(t, tc.code, refusal.ErrorCode)
			assert.Equal(t, tc.message, refusal.ErrorDescription)
		})
	}
}

// Wrong types, fractional numbers, overflow, and malformed bodies get 400 INVALID_REQUEST_BODY
// with nothing written and nothing audited.
func TestSettingsRememberBrowserPut_RefusesMalformedAndWrongTypeBodies(t *testing.T) {
	testCases := []struct {
		name string
		body string
	}{
		{name: "empty body", body: ``},
		{name: "malformed json", body: `{`},
		{name: "trailing garbage", body: `{"enabled":true,"lifetimeDays":30} trailing`},
		{name: "trailing object", body: `{"enabled":true,"lifetimeDays":30}{}`},
		{name: "top-level null", body: `null`},
		{name: "top-level array", body: `[]`},
		{name: "enabled as string", body: `{"enabled":"true","lifetimeDays":30}`},
		{name: "enabled as number", body: `{"enabled":1,"lifetimeDays":30}`},
		{name: "enabled as object", body: `{"enabled":{},"lifetimeDays":30}`},
		{name: "lifetimeDays as string", body: `{"enabled":true,"lifetimeDays":"30"}`},
		{name: "lifetimeDays as bool", body: `{"enabled":true,"lifetimeDays":true}`},
		{name: "lifetimeDays as array", body: `{"enabled":true,"lifetimeDays":[30]}`},
		{name: "lifetimeDays fractional 30.5", body: `{"enabled":true,"lifetimeDays":30.5}`},
		{name: "lifetimeDays fractional 30.0", body: `{"enabled":true,"lifetimeDays":30.0}`},
		{name: "lifetimeDays positive overflow", body: `{"enabled":true,"lifetimeDays":99999999999999999999999999}`},
		{name: "lifetimeDays negative overflow", body: `{"enabled":true,"lifetimeDays":-99999999999999999999999999}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := serveRememberBrowserPut(database, auditLogger, tc.body)

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var refusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
			assert.Equal(t, "INVALID_REQUEST_BODY", refusal.ErrorCode)
			assert.Equal(t, "Invalid request body", refusal.ErrorDescription)
		})
	}
}

// Every validation refusal renders a localized message in all 14 built-in languages.
func TestSettingsRememberBrowserPut_ValidationRefusalsLocalizedInAllBuiltInLanguages(t *testing.T) {
	tags := i18n.CatalogTags()
	require.Len(t, tags, 14)

	cases := []struct {
		name string
		body string
		code string
	}{
		{
			name: "enabled required",
			body: `{"lifetimeDays":30}`,
			code: "handler.settings_remember_browser.enabled_required",
		},
		{
			name: "lifetimeDays required",
			body: `{"enabled":true}`,
			code: "handler.settings_remember_browser.lifetime_days_required",
		},
		{
			name: "lifetimeDays out of range",
			body: `{"enabled":false,"lifetimeDays":91}`,
			code: "handler.settings_remember_browser.lifetime_days_out_of_range",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enRR := serveRememberBrowserPutWithLang(datamocks.NewDatabase(t), handlersmocks.NewAuditLogger(t), tc.body, "en")
			require.Equal(t, http.StatusBadRequest, enRR.Code, enRR.Body.String())
			var enRefusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(enRR.Body.Bytes(), &enRefusal))
			assert.Equal(t, tc.code, enRefusal.ErrorCode)
			assert.NotEmpty(t, enRefusal.ErrorDescription)
			assert.NotEqual(t, tc.code, enRefusal.ErrorDescription)

			for _, tag := range tags {
				if tag == "en" {
					continue
				}
				t.Run(tag, func(t *testing.T) {
					rr := serveRememberBrowserPutWithLang(datamocks.NewDatabase(t), handlersmocks.NewAuditLogger(t), tc.body, tag)
					require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
					var refusal api.ErrorResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
					assert.Equal(t, tc.code, refusal.ErrorCode)
					assert.NotEmpty(t, refusal.ErrorDescription)
					assert.NotEqual(t, tc.code, refusal.ErrorDescription, "locale %s fell back to raw key", tag)
					assert.NotEqual(t, enRefusal.ErrorDescription, refusal.ErrorDescription, "locale %s fell back to English", tag)
					if tc.code == "handler.settings_remember_browser.lifetime_days_out_of_range" {
						assert.Contains(t, refusal.ErrorDescription, "1")
						assert.Contains(t, refusal.ErrorDescription, "90")
					}
				})
			}
		})
	}
}
