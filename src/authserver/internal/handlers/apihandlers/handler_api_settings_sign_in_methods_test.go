package apihandlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/oidc"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/internal/signinmethods"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/logging/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func storedSignInMethodsSettings() *record.Settings {
	return &record.Settings{
		ID:                  1,
		AdminVerification:   record.AdminTrust,
		SignInMethodsLevel1: `["pwd"]`,
		SignInMethodsLevel2: `["otp"]`,
	}
}

func testAdminConsoleClient(defaultACR record.ACRLevel) *record.Client {
	return &record.Client{
		ID:                       99,
		ClientIdentifier:         builtin.AdminConsoleClientIdentifier,
		Enabled:                  true,
		AuthorizationCodeEnabled: true,
		DefaultACRLevel:          defaultACR,
	}
}

func testSignInMethodsSyntheticRegistry(t *testing.T, holdsPasskey, holdsWebAuthn *bool) *signinmethods.Registry {
	t.Helper()
	reg, err := signinmethods.NewRegistryWithDefaults(
		signinmethods.LevelPolicy{Level1: []string{signinmethods.IDPassword}, Level2: []string{signinmethods.IDOTP}},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDPassword,
				FactorKinds: signinmethods.FactorKnowledge,
				AMRValues:   []string{oidc.AuthMethodPassword.String()},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.PasswordHash != "" },
				Step:               signinmethods.Step{State: "level1_password", Path: "/auth/pwd"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:                    "passkey",
				FactorKinds:           signinmethods.FactorPossession | signinmethods.FactorInherence,
				StandaloneMultiFactor: true,
				AMRValues:             []string{"hwk"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && holdsPasskey != nil && *holdsPasskey },
				Needs:              signinmethods.Needs{JavaScript: true},
				Step:               signinmethods.Step{State: "level1_passkey", Path: "/auth/passkey"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "email_code",
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"email_code"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level1 | signinmethods.Level2,
				RequiresEnrollment: false,
				Needs:              signinmethods.Needs{EmailDelivery: true, EmailAddress: true},
				Step:               signinmethods.Step{State: "email_code", Path: "/auth/email-code"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDOTP,
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{oidc.AuthMethodOTP.String()},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && u.OTPEnabled },
				Step:               signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
				SetupStep:          signinmethods.Step{State: "level2_otp", Path: "/auth/otp"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          signinmethods.IDRecoveryCode,
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{oidc.AuthMethodRecoveryCode.String()},
			},
			Flow: signinmethods.Flow{
				FallbackOf: signinmethods.IDOTP,
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "webauthn",
				FactorKinds: signinmethods.FactorPossession,
				AMRValues:   []string{"hwk"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: true,
				Held:               func(u *record.User) bool { return u != nil && holdsWebAuthn != nil && *holdsWebAuthn },
				Needs:              signinmethods.Needs{JavaScript: true},
				Step:               signinmethods.Step{State: "level2_webauthn", Path: "/auth/webauthn"},
				SetupStep:          signinmethods.Step{State: "level2_webauthn_setup", Path: "/auth/webauthn-setup"},
			},
		},
		signinmethods.Method{
			Protocol: signinmethods.Protocol{
				ID:          "pin_no_setup",
				FactorKinds: signinmethods.FactorKnowledge,
				AMRValues:   []string{"pin"},
			},
			Flow: signinmethods.Flow{
				AllowedLevels:      signinmethods.Level2,
				RequiresEnrollment: false,
				Step:               signinmethods.Step{State: "level2_pin", Path: "/auth/pin"},
			},
		},
	)
	require.NoError(t, err)
	return reg
}

func serveSignInMethodsPutMachine(
	database *datamocks.Database,
	auditLogger *handlersmocks.AuditLogger,
	registry *signinmethods.Registry,
	settings *record.Settings,
	body, acceptLanguage string,
) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/sign-in-methods", strings.NewReader(body))
	if settings != nil {
		r = r.WithContext(reqctx.WithSettings(r.Context(), settings))
	}
	r = setTokenContextWithClaims(r, map[string]interface{}{
		"scope": "authserver:manage-settings",
		"sub":   "machine-client",
	})
	if acceptLanguage != "" {
		r = inRequestLanguage(r, acceptLanguage)
	}
	rr := httptest.NewRecorder()
	HandleSettingsSignInMethodsPutWithRegistry(database, auditLogger, registry).ServeHTTP(rr, r)
	return rr
}

func serveSignInMethodsPutUser(
	database *datamocks.Database,
	auditLogger *handlersmocks.AuditLogger,
	registry *signinmethods.Registry,
	settings *record.Settings,
	actingUserID int64,
	claims map[string]interface{},
	body, acceptLanguage string,
) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/sign-in-methods", strings.NewReader(body))
	if settings != nil {
		r = r.WithContext(reqctx.WithSettings(r.Context(), settings))
	}
	if actingUserID > 0 {
		r = r.WithContext(reqctx.WithActingUserID(r.Context(), actingUserID))
	}
	if claims != nil {
		r = setTokenContextWithClaims(r, claims)
	}
	if acceptLanguage != "" {
		r = inRequestLanguage(r, acceptLanguage)
	}
	rr := httptest.NewRecorder()
	HandleSettingsSignInMethodsPutWithRegistry(database, auditLogger, registry).ServeHTTP(rr, r)
	return rr
}

func TestSettingsSignInMethodsGet_DefaultsDiagnosticsAndMissingSettings(t *testing.T) {
	t.Run("default stored policy returns complete representation", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/sign-in-methods", nil)
		r = r.WithContext(reqctx.WithSettings(r.Context(), storedSignInMethodsSettings()))
		rr := httptest.NewRecorder()

		HandleSettingsSignInMethodsGet().ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.JSONEq(t, `{
			"level1": ["pwd"],
			"level2": ["otp"],
			"methods": [
				{"id":"pwd","kinds":["knowledge"],"allowedLevels":[1],"requiresEnrollment":true,"fallbackOf":null,"needs":[],"missingNeeds":[],"available":true},
				{"id":"otp","kinds":["possession"],"allowedLevels":[2],"requiresEnrollment":true,"fallbackOf":null,"needs":[],"missingNeeds":[],"available":true},
				{"id":"recovery_code","kinds":["possession"],"allowedLevels":[2],"requiresEnrollment":true,"fallbackOf":"otp","needs":[],"missingNeeds":[],"available":true}
			],
			"hints": [{"code":"restricted_level1","level":1,"kinds":[]}],
			"warnings": [],
			"diagnostics": []
		}`, rr.Body.String())
	})

	t.Run("invalid stored policy reports diagnostics and logs bounded warnings without raw text", func(t *testing.T) {
		capture := logtest.CaptureSlog(t)
		r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/sign-in-methods", nil)
		r = r.WithContext(reqctx.WithSettings(r.Context(), &record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `["secret_raw_bad_value"]`,
			SignInMethodsLevel2: `not-json`,
		}))
		rr := httptest.NewRecorder()

		HandleSettingsSignInMethodsGet().ServeHTTP(rr, r)

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		var got api.SettingsSignInMethodsResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
		assert.Empty(t, got.Level1)
		assert.Empty(t, got.Level2)
		assert.Equal(t, []api.SignInMethodDiagnosticResponse{
			{Code: "invalid_stored_methods", Level: 1},
			{Code: "no_usable_method", Level: 1},
			{Code: "invalid_stored_methods", Level: 2},
			{Code: "no_usable_method", Level: 2},
		}, got.Diagnostics)

		records := capture.Records()
		require.Len(t, records, 2)
		for _, rec := range records {
			assert.Equal(t, slog.LevelWarn, rec.Level)
			assert.NotContains(t, rec.Message, "secret_raw_bad_value")
			for _, v := range rec.Attrs {
				assert.NotContains(t, fmt.Sprint(v), "secret_raw_bad_value")
			}
		}
	})

	t.Run("missing settings answers 500", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/settings/sign-in-methods", nil)
		rr := httptest.NewRecorder()

		HandleSettingsSignInMethodsGet().ServeHTTP(rr, r)

		assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
	})
}

func TestSettingsSignInMethodsPut_RefusesStructureExtraDuplicateAndMiscasedKeysAsInvalidRequestBody(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "empty body", body: ``},
		{name: "malformed json", body: `{`},
		{name: "top-level array", body: `[]`},
		{name: "top-level null", body: `null`},
		{name: "top-level string", body: `"pwd"`},
		{name: "trailing object", body: `{"level1":["pwd"],"level2":["otp"]}{}`},
		{name: "trailing token", body: `{"level1":["pwd"],"level2":["otp"]} trailing`},
		{name: "extra key", body: `{"level1":["pwd"],"level2":["otp"],"extra":true}`},
		{name: "mis-cased Level1", body: `{"Level1":["pwd"],"level2":["otp"]}`},
		{name: "mis-cased LEVEL2", body: `{"level1":["pwd"],"LEVEL2":["otp"]}`},
		{name: "mis-cased alongside missing other key", body: `{"Level1":["pwd"]}`},
		{name: "duplicate level1", body: `{"level1":["pwd"],"level1":["pwd"],"level2":["otp"]}`},
		{name: "duplicate level2", body: `{"level1":["pwd"],"level2":["otp"],"level2":["otp"]}`},
		{name: "extra key overrides missing level2 (structure first)", body: `{"level1":["pwd"],"extra":1}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			rr := serveSignInMethodsPutMachine(database, auditLogger, signinmethods.Default(), storedSignInMethodsSettings(), tc.body, "")

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var refusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
			assert.Equal(t, "INVALID_REQUEST_BODY", refusal.ErrorCode)
			assert.Empty(t, refusal.ErrorField)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestSettingsSignInMethodsPut_RefusesMissingNullWrongTypeBadItemsAndPolicyWithPointersAndPrecedence(t *testing.T) {
	reg := testSignInMethodsSyntheticRegistry(t, nil, nil)

	cases := []struct {
		name      string
		body      string
		needsTx   bool
		wantCode  string
		wantField string
		forbidVal string
	}{
		{
			name:      "empty object reports missing level1 first",
			body:      `{}`,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsLevelRequired,
			wantField: "/level1",
		},
		{
			name:      "missing level2 reports /level2",
			body:      `{"level1":["pwd"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsLevelRequired,
			wantField: "/level2",
		},
		{
			name:      "null level1 reports /level1",
			body:      `{"level1":null,"level2":["otp"]}`,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsLevelInvalidList,
			wantField: "/level1",
		},
		{
			name:      "non-array level2 reports /level2",
			body:      `{"level1":["pwd"],"level2":"otp"}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsLevelInvalidList,
			wantField: "/level2",
		},
		{
			name:      "non-string item at level1/0",
			body:      `{"level1":[123],"level2":["otp"]}`,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsItemNotString,
			wantField: "/level1/0",
			forbidVal: "123",
		},
		{
			name:      "non-string item at level2/1",
			body:      `{"level1":["pwd"],"level2":["otp",null]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsItemNotString,
			wantField: "/level2/1",
		},
		{
			name:      "empty level1",
			body:      `{"level1":[],"level2":["otp"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsLevelEmpty,
			wantField: "/level1",
		},
		{
			name:      "empty level2",
			body:      `{"level1":["pwd"],"level2":[]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsLevelEmpty,
			wantField: "/level2",
		},
		{
			name:      "unknown method at level1/0 never echoes raw value",
			body:      `{"level1":["bogus_secret_method"],"level2":["otp"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsUnknownMethod,
			wantField: "/level1/0",
			forbidVal: "bogus_secret_method",
		},
		{
			name:      "reserved method mfa at level2/0",
			body:      `{"level1":["pwd"],"level2":["mfa"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsReservedMethod,
			wantField: "/level2/0",
			forbidVal: "mfa",
		},
		{
			name:      "reserved method remembered_browser at level2/0",
			body:      `{"level1":["pwd"],"level2":["remembered_browser"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsReservedMethod,
			wantField: "/level2/0",
			forbidVal: "remembered_browser",
		},
		{
			name:      "fallback recovery_code directly at level2/0",
			body:      `{"level1":["pwd"],"level2":["recovery_code"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsFallbackMethod,
			wantField: "/level2/0",
			forbidVal: "recovery_code",
		},
		{
			name:      "wrong level otp at level1/0",
			body:      `{"level1":["otp"],"level2":["otp"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsWrongLevel,
			wantField: "/level1/0",
		},
		{
			name:      "unavailable method email_code when SMTP disabled at level1/0",
			body:      `{"level1":["email_code"],"level2":["otp"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsUnavailableMethod,
			wantField: "/level1/0",
			forbidVal: "email_code",
		},
		{
			name:      "duplicate method at level2/1",
			body:      `{"level1":["pwd"],"level2":["otp","otp"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsDuplicateMethod,
			wantField: "/level2/1",
		},
		{
			name:      "no universal level2 setup route at /level2",
			body:      `{"level1":["pwd"],"level2":["pin_no_setup"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsNoLevel2SetupRoute,
			wantField: "/level2",
		},
		{
			name:      "level1 policy error beats level2 policy error",
			body:      `{"level1":["unknown_one"],"level2":["unknown_two"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsUnknownMethod,
			wantField: "/level1/0",
		},
		{
			name:      "empty level1 beats null level2",
			body:      `{"level1":[],"level2":null}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsLevelEmpty,
			wantField: "/level1",
		},
		{
			name:      "unknown level1 item beats null level2",
			body:      `{"level1":["unknown_one"],"level2":null}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsUnknownMethod,
			wantField: "/level1/0",
		},
		{
			name:      "wrong-level level1 item beats non-array level2",
			body:      `{"level1":["otp"],"level2":"not-a-list"}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsWrongLevel,
			wantField: "/level1/0",
		},
		{
			name:      "unavailable level1 item under locked settings beats missing level2",
			body:      `{"level1":["email_code"]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsUnavailableMethod,
			wantField: "/level1/0",
		},
		{
			name:      "duplicate level1 item beats non-string level2 item",
			body:      `{"level1":["pwd","pwd"],"level2":[123]}`,
			needsTx:   true,
			wantCode:  i18n.ErrCodeSettingsSignInMethodsDuplicateMethod,
			wantField: "/level1/1",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			if tc.needsTx {
				expectSettingsSave(database)
			}

			rr := serveSignInMethodsPutMachine(database, auditLogger, reg, storedSignInMethodsSettings(), tc.body, "en")

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			var refusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
			assert.Equal(t, tc.wantCode, refusal.ErrorCode)
			assert.Equal(t, tc.wantField, refusal.ErrorField)
			assert.NotEmpty(t, refusal.ErrorDescription)
			if tc.forbidVal != "" {
				assert.NotContains(t, refusal.ErrorDescription, tc.forbidVal)
			}
			database.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestSettingsSignInMethodsPut_ValidationRefusalsLocalizedInAllBuiltInLanguages(t *testing.T) {
	tags := i18n.CatalogTags()
	require.Len(t, tags, 15)

	holdsPasskey := true
	holdsWebAuthn := true
	reg := testSignInMethodsSyntheticRegistry(t, &holdsPasskey, &holdsWebAuthn)

	type langCase struct {
		name      string
		wantCode  string
		wantField string
		serve     func(lang string) *httptest.ResponseRecorder
	}

	machineCase := func(name, body, wantCode, wantField string, needsTx bool) langCase {
		return langCase{
			name:      name,
			wantCode:  wantCode,
			wantField: wantField,
			serve: func(lang string) *httptest.ResponseRecorder {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				if needsTx {
					expectSettingsSave(database)
				}
				return serveSignInMethodsPutMachine(database, auditLogger, reg, storedSignInMethodsSettings(), body, lang)
			},
		}
	}

	userCase := func(name, body, wantCode, wantField string, settings *record.Settings, user *record.User, consoleClient *record.Client) langCase {
		return langCase{
			name:      name,
			wantCode:  wantCode,
			wantField: wantField,
			serve: func(lang string) *httptest.ResponseRecorder {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				database.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
					Return(consoleClient, nil).Once()
				datamocks.ExpectRunInTransaction(database, settingsSaveTx)
				database.EXPECT().GetUserByIDForUpdate(mock.Anything, settingsSaveTx, user.ID).Return(user, nil).Once()
				database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, settings.ID).Return(nil).Once()
				database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, settings.ID).Return(settings, nil).Once()
				if consoleClient != nil {
					database.EXPECT().GetClientByIDForPolicyShare(mock.Anything, settingsSaveTx, consoleClient.ID).Return(consoleClient, nil).Once()
				} else {
					database.EXPECT().GetClientByClientIdentifier(mock.Anything, settingsSaveTx, builtin.AdminConsoleClientIdentifier).Return(nil, nil).Once()
				}
				return serveSignInMethodsPutUser(database, auditLogger, reg, settings, user.ID, map[string]interface{}{
					"scope":     "authserver:manage-settings",
					"sub":       user.Subject,
					"auth_time": float64(1700000000),
				}, body, lang)
			},
		}
	}

	cases := []langCase{
		machineCase("level required", `{}`, i18n.ErrCodeSettingsSignInMethodsLevelRequired, "/level1", false),
		machineCase("level invalid list", `{"level1":null,"level2":["otp"]}`, i18n.ErrCodeSettingsSignInMethodsLevelInvalidList, "/level1", false),
		machineCase("item not string", `{"level1":[1],"level2":["otp"]}`, i18n.ErrCodeSettingsSignInMethodsItemNotString, "/level1/0", false),
		machineCase("level empty", `{"level1":[],"level2":["otp"]}`, i18n.ErrCodeSettingsSignInMethodsLevelEmpty, "/level1", true),
		machineCase("unknown method", `{"level1":["nope"],"level2":["otp"]}`, i18n.ErrCodeSettingsSignInMethodsUnknownMethod, "/level1/0", true),
		machineCase("reserved method", `{"level1":["pwd"],"level2":["mfa"]}`, i18n.ErrCodeSettingsSignInMethodsReservedMethod, "/level2/0", true),
		machineCase("fallback method", `{"level1":["pwd"],"level2":["recovery_code"]}`, i18n.ErrCodeSettingsSignInMethodsFallbackMethod, "/level2/0", true),
		machineCase("wrong level", `{"level1":["otp"],"level2":["otp"]}`, i18n.ErrCodeSettingsSignInMethodsWrongLevel, "/level1/0", true),
		machineCase("unavailable method", `{"level1":["email_code"],"level2":["otp"]}`, i18n.ErrCodeSettingsSignInMethodsUnavailableMethod, "/level1/0", true),
		machineCase("duplicate method", `{"level1":["pwd"],"level2":["otp","otp"]}`, i18n.ErrCodeSettingsSignInMethodsDuplicateMethod, "/level2/1", true),
		machineCase("no level2 setup route", `{"level1":["pwd"],"level2":["pin_no_setup"]}`, i18n.ErrCodeSettingsSignInMethodsNoLevel2SetupRoute, "/level2", true),
		userCase("admin console client unavailable", `{"level1":["pwd"],"level2":["otp"]}`,
			i18n.ErrCodeSettingsSignInMethodsAdminConsoleClientUnavailable, "/level1",
			storedSignInMethodsSettings(),
			&record.User{ID: 7, Subject: "admin-sub", Enabled: true, PasswordHash: "hash", OTPEnabled: true},
			nil,
		),
		userCase("admin level1 unusable", `{"level1":["pwd"],"level2":["otp"]}`,
			i18n.ErrCodeSettingsSignInMethodsAdminLevel1Unusable, "/level1",
			storedSignInMethodsSettings(),
			&record.User{ID: 7, Subject: "admin-sub", Enabled: true, PasswordHash: "", OTPEnabled: true},
			testAdminConsoleClient(record.ACRLevel2Optional),
		),
		userCase("admin selective requires password", `{"level1":["passkey"],"level2":["otp"]}`,
			i18n.ErrCodeSettingsSignInMethodsAdminSelectiveRequiresPwd, "/level1",
			&record.Settings{ID: 1, AdminVerification: record.AdminSelective, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`},
			&record.User{ID: 7, Subject: "admin-sub", Enabled: true, PasswordHash: "hash", OTPEnabled: false},
			testAdminConsoleClient(record.ACRLevel2Optional),
		),
		userCase("admin verification requires otp", `{"level1":["pwd"],"level2":["webauthn"]}`,
			i18n.ErrCodeSettingsSignInMethodsAdminVerificationRequiresOTP, "/level2",
			&record.Settings{ID: 1, AdminVerification: record.AdminVerifyAtEntry, SignInMethodsLevel1: `["pwd"]`, SignInMethodsLevel2: `["otp"]`},
			&record.User{ID: 7, Subject: "admin-sub", Enabled: true, PasswordHash: "hash", OTPEnabled: true},
			testAdminConsoleClient(record.ACRLevel2Optional),
		),
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enRR := tc.serve("en")
			require.Equal(t, http.StatusBadRequest, enRR.Code, enRR.Body.String())
			var enRefusal api.ErrorResponse
			require.NoError(t, json.Unmarshal(enRR.Body.Bytes(), &enRefusal))
			assert.Equal(t, tc.wantCode, enRefusal.ErrorCode)
			assert.Equal(t, tc.wantField, enRefusal.ErrorField)
			assert.NotEmpty(t, enRefusal.ErrorDescription)
			assert.NotEqual(t, tc.wantCode, enRefusal.ErrorDescription)

			for _, tag := range tags {
				if tag == "en" {
					continue
				}
				t.Run(tag, func(t *testing.T) {
					rr := tc.serve(tag)
					require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
					var refusal api.ErrorResponse
					require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
					assert.Equal(t, tc.wantCode, refusal.ErrorCode)
					assert.Equal(t, tc.wantField, refusal.ErrorField)
					assert.NotEmpty(t, refusal.ErrorDescription)
					assert.NotEqual(t, tc.wantCode, refusal.ErrorDescription, "locale %s fell back to raw key", tag)
					assert.NotEqual(t, enRefusal.ErrorDescription, refusal.ErrorDescription, "locale %s fell back to English", tag)
				})
			}
		})
	}
}

func TestSettingsSignInMethodsPut_IdentityLockOrderPersonalProtectionAndMachineExemption(t *testing.T) {
	t.Run("missing validated token fails closed with 500 and never treats as machine", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		rr := serveSignInMethodsPutUser(database, auditLogger, signinmethods.Default(), storedSignInMethodsSettings(),
			0, nil, `{"level1":["pwd"],"level2":["otp"]}`, "en")

		assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("user-bound token missing ActingUserID fails closed with 401 and never treats as machine", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		rr := serveSignInMethodsPutUser(database, auditLogger, signinmethods.Default(), storedSignInMethodsSettings(),
			0, map[string]interface{}{
				"scope":     "authserver:manage-settings",
				"sub":       "admin-sub",
				"auth_time": float64(1700000000),
			}, `{"level1":["pwd"],"level2":["otp"]}`, "en")

		require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
		var refusal api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
		assert.Equal(t, "INVALID_TOKEN", refusal.ErrorCode)
		database.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("user-bound token with blank sub fails closed with 401", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		rr := serveSignInMethodsPutUser(database, auditLogger, signinmethods.Default(), storedSignInMethodsSettings(),
			7, map[string]interface{}{
				"scope":     "authserver:manage-settings",
				"sub":       "   ",
				"auth_time": float64(1700000000),
			}, `{"level1":["pwd"],"level2":["otp"]}`, "en")

		require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
		var refusal api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
		assert.Equal(t, "INVALID_TOKEN", refusal.ErrorCode)
	})

	t.Run("locked acting user missing or disabled fails closed with 401", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			user *record.User
		}{
			{name: "deleted user", user: nil},
			{name: "disabled user", user: &record.User{ID: 7, Subject: "admin-sub", Enabled: false, PasswordHash: "hash"}},
			{name: "subject mismatch", user: &record.User{ID: 7, Subject: "other-sub", Enabled: true, PasswordHash: "hash"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				console := testAdminConsoleClient(record.ACRLevel2Optional)
				database.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).Return(console, nil).Once()
				datamocks.ExpectRunInTransaction(database, settingsSaveTx)
				database.EXPECT().GetUserByIDForUpdate(mock.Anything, settingsSaveTx, int64(7)).Return(tc.user, nil).Once()
				database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Once()
				database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).Return(storedSignInMethodsSettings(), nil).Once()
				database.EXPECT().GetClientByIDForPolicyShare(mock.Anything, settingsSaveTx, console.ID).Return(console, nil).Once()

				rr := serveSignInMethodsPutUser(database, auditLogger, signinmethods.Default(), storedSignInMethodsSettings(),
					7, map[string]interface{}{
						"scope":     "authserver:manage-settings",
						"sub":       "admin-sub",
						"auth_time": float64(1700000000),
					}, `{"level1":["pwd"],"level2":["otp"]}`, "en")

				require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
				var refusal api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &refusal))
				assert.Equal(t, "INVALID_TOKEN", refusal.ErrorCode)
				database.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("user grant locks acting user, settings, then built-in console client even when token came from another client", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		user := &record.User{ID: 7, Subject: "admin-sub", Enabled: true, PasswordHash: "hash", OTPEnabled: true}
		console := testAdminConsoleClient(record.ACRLevel2Optional)
		var steps []string

		database.EXPECT().GetClientByClientIdentifier(mock.Anything, (*sql.Tx)(nil), builtin.AdminConsoleClientIdentifier).
			Return(console, nil).Once()
		datamocks.ExpectRunInTransaction(database, settingsSaveTx)
		database.EXPECT().GetUserByIDForUpdate(mock.Anything, settingsSaveTx, int64(7)).
			RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.User, error) {
				steps = append(steps, "lock_user")
				return user, nil
			}).Once()
		database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).
			RunAndReturn(func(context.Context, *sql.Tx, int64) error {
				steps = append(steps, "lock_settings")
				return nil
			}).Once()
		database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).
			RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Settings, error) {
				steps = append(steps, "read_settings")
				return &record.Settings{
					ID:                  1,
					AdminVerification:   record.AdminSelective,
					SignInMethodsLevel1: `["pwd","corrupt"]`,
					SignInMethodsLevel2: `["otp"]`,
				}, nil
			}).Once()
		database.EXPECT().GetClientByIDForPolicyShare(mock.Anything, settingsSaveTx, console.ID).
			RunAndReturn(func(context.Context, *sql.Tx, int64) (*record.Client, error) {
				steps = append(steps, "lock_console_client")
				return console, nil
			}).Once()
		database.EXPECT().GetAllClients(mock.Anything, settingsSaveTx).Return(nil, nil).Once()
		database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).
			RunAndReturn(func(_ context.Context, _ *sql.Tx, s *record.Settings) error {
				steps = append(steps, "update_settings")
				assert.Equal(t, `["pwd"]`, s.SignInMethodsLevel1)
				assert.Equal(t, `["otp"]`, s.SignInMethodsLevel2)
				return nil
			}).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedSignInMethodsSettings, map[string]interface{}{
			"actor_source":   audit.SignInMethodsActorSourceAdministrator,
			"logged_in_user": "admin-sub",
			"old": map[string]interface{}{
				"level1":         []string{"pwd"},
				"level2":         []string{"otp"},
				"invalid_levels": []int{1},
			},
			"new": map[string]interface{}{
				"level1": []string{"pwd"},
				"level2": []string{"otp"},
			},
		}).Return().Once()

		rr := serveSignInMethodsPutUser(database, auditLogger, signinmethods.Default(), storedSignInMethodsSettings(),
			7, map[string]interface{}{
				"scope":     "authserver:manage-settings",
				"sub":       "admin-sub",
				"client_id": "some-other-third-party-client",
				"auth_time": float64(1700000000),
			}, `{"level1":["pwd"],"level2":["otp"]}`, "en")

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		assert.Equal(t, []string{"lock_user", "lock_settings", "read_settings", "lock_console_client", "update_settings"}, steps)
		auditLogger.AssertNumberOfCalls(t, "Log", 1)
	})

	t.Run("machine grant bypasses personal check, repairs corrupt storage, and audits actor_source client", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		datamocks.ExpectRunInTransaction(database, settingsSaveTx)
		database.EXPECT().AcquireSettingsRow(mock.Anything, settingsSaveTx, int64(1)).Return(nil).Once()
		database.EXPECT().GetSettingsByID(mock.Anything, settingsSaveTx, int64(1)).Return(&record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `corrupt`,
			SignInMethodsLevel2: `["otp"]`,
		}, nil).Once()
		database.EXPECT().GetAllClients(mock.Anything, settingsSaveTx).Return(nil, nil).Once()
		database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).Return(nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedSignInMethodsSettings, map[string]interface{}{
			"actor_source":   audit.SignInMethodsActorSourceClient,
			"logged_in_user": "machine-client",
			"old": map[string]interface{}{
				"level1":         []string{},
				"level2":         []string{"otp"},
				"invalid_levels": []int{1},
			},
			"new": map[string]interface{}{
				"level1": []string{"pwd"},
				"level2": []string{"otp"},
			},
		}).Return().Once()

		rr := serveSignInMethodsPutMachine(database, auditLogger, signinmethods.Default(), storedSignInMethodsSettings(),
			`{"level1":["pwd"],"level2":["otp"]}`, "en")

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		database.AssertNotCalled(t, "GetUserByIDForUpdate", mock.Anything, mock.Anything, mock.Anything)
		database.AssertNotCalled(t, "GetClientByIDForPolicyShare", mock.Anything, mock.Anything, mock.Anything)
		auditLogger.AssertNumberOfCalls(t, "Log", 1)
	})

	t.Run("true no-op still validates and emits zero audit events", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectSettingsSave(database)
		database.EXPECT().GetAllClients(mock.Anything, settingsSaveTx).Return(nil, nil).Once()
		database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).Return(nil).Once()

		rr := serveSignInMethodsPutMachine(database, auditLogger, signinmethods.Default(), storedSignInMethodsSettings(),
			`{"level1":["pwd"],"level2":["otp"]}`, "en")

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestSettingsSignInMethodsPut_DeadlockRetryAndRollbackAuditOnlyCommittedAttempt(t *testing.T) {
	t.Run("deadlock retry emits only committed attempt old/new without invalid_levels when clean reorder", func(t *testing.T) {
		holdsWebAuthn := true
		reg := testSignInMethodsSyntheticRegistry(t, nil, &holdsWebAuthn)
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)

		tx1, tx2 := &sql.Tx{}, &sql.Tx{}
		database.EXPECT().RunInTransaction(mock.Anything, mock.AnythingOfType("func(*sql.Tx) error")).
			RunAndReturn(func(_ context.Context, fn func(tx *sql.Tx) error) error {
				require.NoError(t, fn(tx1))
				return fn(tx2)
			}).Once()

		// Attempt 1 sees corrupt stored level1 (repair); attempt 2 sees valid clean stored policy (reorder only).
		database.EXPECT().AcquireSettingsRow(mock.Anything, tx1, int64(1)).Return(nil).Once()
		database.EXPECT().GetSettingsByID(mock.Anything, tx1, int64(1)).Return(&record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `corrupt`,
			SignInMethodsLevel2: `["otp"]`,
		}, nil).Once()
		database.EXPECT().GetAllClients(mock.Anything, tx1).Return(nil, nil).Once()
		database.EXPECT().UpdateSettings(mock.Anything, tx1, mock.Anything).Return(nil).Once()

		database.EXPECT().AcquireSettingsRow(mock.Anything, tx2, int64(1)).Return(nil).Once()
		database.EXPECT().GetSettingsByID(mock.Anything, tx2, int64(1)).Return(&record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `["pwd"]`,
			SignInMethodsLevel2: `["otp","webauthn"]`,
		}, nil).Once()
		database.EXPECT().GetAllClients(mock.Anything, tx2).Return(nil, nil).Once()
		database.EXPECT().UpdateSettings(mock.Anything, tx2, mock.Anything).Return(nil).Once()

		// Committed attempt is a clean reorder: NO old.invalid_levels!
		auditLogger.On("Log", mock.Anything, audit.EventUpdatedSignInMethodsSettings, map[string]interface{}{
			"actor_source":   audit.SignInMethodsActorSourceClient,
			"logged_in_user": "machine-client",
			"old": map[string]interface{}{
				"level1": []string{"pwd"},
				"level2": []string{"otp", "webauthn"},
			},
			"new": map[string]interface{}{
				"level1": []string{"pwd"},
				"level2": []string{"webauthn", "otp"},
			},
		}).Return().Once()

		rr := serveSignInMethodsPutMachine(database, auditLogger, reg, storedSignInMethodsSettings(),
			`{"level1":["pwd"],"level2":["webauthn","otp"]}`, "en")

		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		auditLogger.AssertNumberOfCalls(t, "Log", 1)
	})

	t.Run("rollback emits zero audit events", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		expectSettingsSave(database)
		database.EXPECT().GetAllClients(mock.Anything, settingsSaveTx).Return(nil, nil).Once()
		database.EXPECT().UpdateSettings(mock.Anything, settingsSaveTx, mock.Anything).
			Return(errors.New("commit failed")).Once()

		rr := serveSignInMethodsPutMachine(database, auditLogger, signinmethods.Default(), &record.Settings{
			ID:                  1,
			SignInMethodsLevel1: `corrupt`,
			SignInMethodsLevel2: `["otp"]`,
		}, `{"level1":["pwd"],"level2":["otp"]}`, "en")

		assert.Equal(t, http.StatusInternalServerError, rr.Code, rr.Body.String())
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestDeploymentMethodsRefuseFirstBlockedClient(t *testing.T) {
	db := datamocks.NewDatabase(t)
	expectSettingsSave(db)
	db.EXPECT().GetAllClients(mock.Anything, settingsSaveTx).Return([]record.Client{
		{ID: 9, ClientIdentifier: "other", DisabledSignInMethods: `["pwd"]`},
		{ID: 2, ClientIdentifier: "portal", DisabledSignInMethods: `["otp"]`},
	}, nil).Once()
	rr := serveSignInMethodsPutMachine(db, handlersmocks.NewAuditLogger(t), signinmethods.Default(), storedSignInMethodsSettings(), `{"level1":["pwd"],"level2":["otp"]}`, "en")
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	code, description, field := decodeClientErrorEnvelope(t, rr)
	assert.Equal(t, "handler.client.methods_blocked", code)
	assert.Equal(t, "/level2", field)
	assert.Contains(t, description, "portal")
	assert.Contains(t, description, "level 2")
}
