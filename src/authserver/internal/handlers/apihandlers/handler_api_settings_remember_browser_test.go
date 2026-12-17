package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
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

func serveRememberBrowserPutAsAdminUser(database *datamocks.Database, auditLogger *handlersmocks.AuditLogger, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/remember-browser", strings.NewReader(body))
	ctx := reqctx.WithSettings(r.Context(), storedRememberBrowserSettings())
	ctx = reqctx.WithActingUserID(ctx, 7)
	r = r.WithContext(ctx)
	r = setTokenContextWithClaims(r, map[string]interface{}{
		"scope":     "authserver:manage",
		"sub":       "admin-user-subject",
		"auth_time": float64(1700000000),
	})
	rr := httptest.NewRecorder()
	HandleSettingsRememberBrowserPut(database, auditLogger).ServeHTTP(rr, r)
	return rr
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
// or false. Explicit false is preserved, unchanged saves still write and audit once, and committed
// disable/shorten policy effects emit one global summary without a user_id only when at least one
// row was affected (#1170 decisions 5 and 12).
func TestSettingsRememberBrowserPut_SavesBoundariesExplicitFalseAndUnchanged(t *testing.T) {
	testCases := []struct {
		name               string
		body               string
		asAdminUser        bool
		wantEnabled        bool
		wantLifetime       int
		wantDeleteAll      bool
		deleteCount        int64
		wantCapDays        int
		capCount           int64
		wantEffectEvent    string
		wantEffectReason   string
		wantEffectCount    int64
		wantEffectActorSrc string
		wantJSON           string
	}{
		{
			name:               "enabled at lower boundary 1 caps rows for client grant",
			body:               `{"enabled":true,"lifetimeDays":1}`,
			wantEnabled:        true,
			wantLifetime:       1,
			wantCapDays:        1,
			capCount:           1,
			wantEffectEvent:    "remembered_browser_expiry_shortened",
			wantEffectReason:   "policy_shortened",
			wantEffectCount:    1,
			wantEffectActorSrc: "client",
			wantJSON:           `{"enabled":true,"lifetimeDays":1}`,
		},
		{
			name:               "enabled at lower boundary 1 caps rows for user-bound administrator",
			body:               `{"enabled":true,"lifetimeDays":1}`,
			asAdminUser:        true,
			wantEnabled:        true,
			wantLifetime:       1,
			wantCapDays:        1,
			capCount:           3,
			wantEffectEvent:    "remembered_browser_expiry_shortened",
			wantEffectReason:   "policy_shortened",
			wantEffectCount:    3,
			wantEffectActorSrc: "administrator",
			wantJSON:           `{"enabled":true,"lifetimeDays":1}`,
		},
		{
			name:         "shorten affecting zero rows emits only settings event",
			body:         `{"enabled":true,"lifetimeDays":7}`,
			wantEnabled:  true,
			wantLifetime: 7,
			wantCapDays:  7,
			capCount:     0,
			wantJSON:     `{"enabled":true,"lifetimeDays":7}`,
		},
		{
			name:         "enabled at upper boundary 90",
			body:         `{"enabled":true,"lifetimeDays":90}`,
			wantEnabled:  true,
			wantLifetime: 90,
			wantJSON:     `{"enabled":true,"lifetimeDays":90}`,
		},
		{
			name:               "explicit false at lower boundary 1 deletes rows for client grant",
			body:               `{"enabled":false,"lifetimeDays":1}`,
			wantEnabled:        false,
			wantLifetime:       1,
			wantDeleteAll:      true,
			deleteCount:        2,
			wantEffectEvent:    "remembered_browser_forgotten",
			wantEffectReason:   "policy_disabled",
			wantEffectCount:    2,
			wantEffectActorSrc: "client",
			wantJSON:           `{"enabled":false,"lifetimeDays":1}`,
		},
		{
			name:               "explicit false with 30 days deletes rows for user-bound administrator",
			body:               `{"enabled":false,"lifetimeDays":30}`,
			asAdminUser:        true,
			wantEnabled:        false,
			wantLifetime:       30,
			wantDeleteAll:      true,
			deleteCount:        5,
			wantEffectEvent:    "remembered_browser_forgotten",
			wantEffectReason:   "policy_disabled",
			wantEffectCount:    5,
			wantEffectActorSrc: "administrator",
			wantJSON:           `{"enabled":false,"lifetimeDays":30}`,
		},
		{
			name:          "explicit false at upper boundary 90 deleting zero rows emits only settings event",
			body:          `{"enabled":false,"lifetimeDays":90}`,
			wantEnabled:   false,
			wantLifetime:  90,
			wantDeleteAll: true,
			deleteCount:   0,
			wantJSON:      `{"enabled":false,"lifetimeDays":90}`,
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
			if tc.wantDeleteAll {
				database.EXPECT().DeleteAllRememberedBrowsers(mock.Anything, settingsSaveTx).Return(tc.deleteCount, nil).Once()
			}
			if tc.wantCapDays > 0 {
				database.EXPECT().CapRememberedBrowserExpiries(mock.Anything, settingsSaveTx, tc.wantCapDays).Return(tc.capCount, nil).Once()
			}
			wantCaller := grantCaller
			if tc.asAdminUser {
				wantCaller = "admin-user-subject"
			}
			auditLogger.On("Log", mock.Anything, audit.EventUpdatedRememberBrowserSettings, map[string]interface{}{
				"logged_in_user": wantCaller,
				"old": map[string]interface{}{
					"enabled":            true,
					"admin_verification": "",
					"lifetime_days":      30,
				},
				"new": map[string]interface{}{
					"enabled":            tc.wantEnabled,
					"admin_verification": "",
					"lifetime_days":      tc.wantLifetime,
				},
			}).Return().Once()
			wantCalls := 1
			if tc.wantEffectEvent != "" {
				wantCalls = 2
				auditLogger.On("Log", mock.Anything, tc.wantEffectEvent, map[string]interface{}{
					"logged_in_user": wantCaller,
					"actor_source":   tc.wantEffectActorSrc,
					"reason":         tc.wantEffectReason,
					"affected_count": tc.wantEffectCount,
				}).Return().Once()
			}

			var rr *httptest.ResponseRecorder
			if tc.asAdminUser {
				rr = serveRememberBrowserPutAsAdminUser(database, auditLogger, tc.body)
			} else {
				rr = serveRememberBrowserPut(database, auditLogger, tc.body)
			}

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			assert.Equal(t, tc.wantEnabled, saved.RememberBrowserEnabled)
			assert.Equal(t, tc.wantLifetime, saved.RememberBrowserLifetimeDays)
			assert.JSONEq(t, tc.wantJSON, rr.Body.String())
			auditLogger.AssertNumberOfCalls(t, "Log", wantCalls)
		})
	}
}

func TestSettingsRememberBrowserPut_PolicyTransitionErrorsFailWithoutAuditAndRerunsUseCommittedOldPolicy(t *testing.T) {
	t.Run("disable transition failure answers 500 and emits no audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectSettingsSave(database)
		database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).Return(nil).Once()
		database.EXPECT().DeleteAllRememberedBrowsers(mock.Anything, settingsSaveTx).Return(int64(0), errors.New("delete failed")).Once()

		rr := serveRememberBrowserPut(database, auditLogger, `{"enabled":false,"lifetimeDays":30}`)

		assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("shorten transition failure answers 500 and emits no audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectSettingsSave(database)
		database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).Return(nil).Once()
		database.EXPECT().CapRememberedBrowserExpiries(mock.Anything, settingsSaveTx, 7).Return(int64(0), errors.New("cap failed")).Once()

		rr := serveRememberBrowserPut(database, auditLogger, `{"enabled":true,"lifetimeDays":7}`)

		assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("deadlock retry recomputes transition from the committed attempt's locked old policy", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		datamocks.ExpectRunInTransactionRerun(database, settingsSaveTx)
		database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Times(2)
		attempt := 0
		database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
			RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
				attempt++
				stored := storedRememberBrowserSettings()
				if attempt == 2 {
					// Another save disabled remembered browsers before the retry attempt ran,
					// so attempt 2 is a re-enable (no cap write) rather than a shorten.
					stored.RememberBrowserEnabled = false
				}
				return stored, nil
			}).Times(2)
		database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).Return(nil).Times(2)
		// Only attempt 1 (enabled 30 -> enabled 14) runs CapRememberedBrowserExpiries; attempt 2 (disabled 30 -> enabled 14) must not.
		database.EXPECT().CapRememberedBrowserExpiries(mock.Anything, settingsSaveTx, 14).Return(int64(1), nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRememberBrowserSettings, map[string]interface{}{
			"logged_in_user": grantCaller,
			"old": map[string]interface{}{
				"enabled":            false,
				"admin_verification": "",
				"lifetime_days":      30,
			},
			"new": map[string]interface{}{
				"enabled":            true,
				"admin_verification": "",
				"lifetime_days":      14,
			},
		}).Return().Once()

		rr := serveRememberBrowserPut(database, auditLogger, `{"enabled":true,"lifetimeDays":14}`)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"enabled":true,"lifetimeDays":14}`, rr.Body.String())
		auditLogger.AssertNumberOfCalls(t, "Log", 1)
	})

	t.Run("deadlock retry publishes only the committing attempt's positive effect count", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		datamocks.ExpectRunInTransactionRerun(database, settingsSaveTx)
		database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Times(2)
		database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
			RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
				return storedRememberBrowserSettings(), nil
			}).Times(2)
		database.On("UpdateSettings", mock.Anything, settingsSaveTx, mock.AnythingOfType("*record.Settings")).Return(nil).Times(2)
		attempt := 0
		database.EXPECT().DeleteAllRememberedBrowsers(mock.Anything, settingsSaveTx).
			RunAndReturn(func(context.Context, *sql.Tx) (int64, error) {
				attempt++
				if attempt == 1 {
					return 2, nil
				}
				return 4, nil
			}).Times(2)
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedRememberBrowserSettings, map[string]interface{}{
			"logged_in_user": "admin-user-subject",
			"old": map[string]interface{}{
				"enabled":            true,
				"admin_verification": "",
				"lifetime_days":      30,
			},
			"new": map[string]interface{}{
				"enabled":            false,
				"admin_verification": "",
				"lifetime_days":      30,
			},
		}).Return().Once()
		auditLogger.On("Log", mock.Anything, "remembered_browser_forgotten", map[string]interface{}{
			"logged_in_user": "admin-user-subject",
			"actor_source":   "administrator",
			"reason":         "policy_disabled",
			"affected_count": int64(4),
		}).Return().Once()

		rr := serveRememberBrowserPutAsAdminUser(database, auditLogger, `{"enabled":false,"lifetimeDays":30}`)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{"enabled":false,"lifetimeDays":30}`, rr.Body.String())
		auditLogger.AssertNumberOfCalls(t, "Log", 2)
	})

	t.Run("uncertain commit answers 500 and emits no settings or policy effect audit event", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("RunInTransaction", mock.Anything, mock.AnythingOfType("func(*sql.Tx) error")).
			Return(errors.New("commit outcome unknown")).Once()

		rr := serveRememberBrowserPut(database, auditLogger, `{"enabled":false,"lifetimeDays":30}`)

		assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// Missing or null fields and out-of-range lifetimes (including when disabled) get field-specific
// 400 error codes, write nothing, and emit no audit event. Localized wording and bounds are
// checked by TestSettingsRememberBrowserPut_ValidationRefusalsLocalizedInAllBuiltInLanguages and
// refusal_language_settings_test.go.
func TestSettingsRememberBrowserPut_RefusesMissingNullAndOutOfRangeValues(t *testing.T) {
	testCases := []struct {
		name string
		body string
		code string
	}{
		{
			name: "empty object",
			body: `{}`,
			code: "handler.settings_remember_browser.enabled_required",
		},
		{
			name: "enabled absent",
			body: `{"lifetimeDays":30}`,
			code: "handler.settings_remember_browser.enabled_required",
		},
		{
			name: "enabled null",
			body: `{"enabled":null,"lifetimeDays":30}`,
			code: "handler.settings_remember_browser.enabled_required",
		},
		{
			name: "lifetimeDays absent when enabled",
			body: `{"enabled":true}`,
			code: "handler.settings_remember_browser.lifetime_days_required",
		},
		{
			name: "lifetimeDays absent when disabled",
			body: `{"enabled":false}`,
			code: "handler.settings_remember_browser.lifetime_days_required",
		},
		{
			name: "lifetimeDays null when enabled",
			body: `{"enabled":true,"lifetimeDays":null}`,
			code: "handler.settings_remember_browser.lifetime_days_required",
		},
		{
			name: "lifetimeDays null when disabled",
			body: `{"enabled":false,"lifetimeDays":null}`,
			code: "handler.settings_remember_browser.lifetime_days_required",
		},
		{
			name: "lifetimeDays zero when enabled",
			body: `{"enabled":true,"lifetimeDays":0}`,
			code: "handler.settings_remember_browser.lifetime_days_out_of_range",
		},
		{
			name: "lifetimeDays zero when disabled",
			body: `{"enabled":false,"lifetimeDays":0}`,
			code: "handler.settings_remember_browser.lifetime_days_out_of_range",
		},
		{
			name: "lifetimeDays negative when enabled",
			body: `{"enabled":true,"lifetimeDays":-7}`,
			code: "handler.settings_remember_browser.lifetime_days_out_of_range",
		},
		{
			name: "lifetimeDays negative when disabled",
			body: `{"enabled":false,"lifetimeDays":-1}`,
			code: "handler.settings_remember_browser.lifetime_days_out_of_range",
		},
		{
			name: "lifetimeDays 91 when enabled",
			body: `{"enabled":true,"lifetimeDays":91}`,
			code: "handler.settings_remember_browser.lifetime_days_out_of_range",
		},
		{
			name: "lifetimeDays 91 when disabled",
			body: `{"enabled":false,"lifetimeDays":91}`,
			code: "handler.settings_remember_browser.lifetime_days_out_of_range",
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
			assert.NotEmpty(t, refusal.ErrorDescription)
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
		{name: "unknown policy", body: `{"enabled":true,"lifetimeDays":30,"adminVerification":"other"}`},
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
			assert.NotEmpty(t, refusal.ErrorDescription)
		})
	}
}

// Every validation refusal renders a localized message in all 15 built-in languages.
func TestSettingsRememberBrowserPut_ValidationRefusalsLocalizedInAllBuiltInLanguages(t *testing.T) {
	tags := i18n.CatalogTags()
	require.Len(t, tags, 15)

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
			if tc.code == "handler.settings_remember_browser.lifetime_days_out_of_range" {
				assert.Contains(t, enRefusal.ErrorDescription, "1")
				assert.Contains(t, enRefusal.ErrorDescription, "90")
			}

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
