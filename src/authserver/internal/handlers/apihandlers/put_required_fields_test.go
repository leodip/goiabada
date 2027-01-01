package apihandlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/accountvalidation"
	"github.com/leodip/goiabada/authserver/internal/audit"
	datamocks "github.com/leodip/goiabada/authserver/internal/data/mocks"
	handlersmocks "github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestHandleSettingsGeneralPut_RefusesOmittedPKCERequired(t *testing.T) {
	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	stored := &record.Settings{
		ID:                     1,
		AppName:                "Acme",
		Issuer:                 "https://auth.example.com",
		PasswordPolicy:         record.PasswordPolicyMedium,
		PKCERequired:           true,
		AccountDeletionEnabled: true,
		AccountHubEnabled:      true,
	}

	// Every field but pkceRequired, so nothing else can answer for it (#1318).
	body := `{"appName":"Acme Renamed","issuer":"https://auth.example.com","selfRegistrationEnabled":false,` +
		`"selfRegistrationRequiresEmailVerification":false,"dynamicClientRegistrationEnabled":false,"passwordPolicy":"medium",` +
		`"implicitFlowEnabled":false,"resourceOwnerPasswordCredentialsEnabled":false,"accountDeletionEnabled":true,"accountHubEnabled":true}`
	req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/general", bytes.NewBufferString(body))
	req = req.WithContext(reqctx.WithSettings(req.Context(), stored))
	rr := httptest.NewRecorder()

	HandleSettingsGeneralPut(database, auditLogger, "https://auth.example.com").ServeHTTP(rr, req)

	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	var errResp api.ErrorResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
	assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
	assert.Equal(t, "/pkceRequired", errResp.ErrorField)
	database.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

func TestDecodePutBody_StrictObjectAndEdgeCases(t *testing.T) {
	type sampleReq struct {
		Name     string  `json:"name" put:"required"`
		Count    int     `json:"count" put:"required"`
		Enabled  bool    `json:"enabled" put:"required"`
		Tags     []int64 `json:"tags" put:"required"`
		Nullable *bool   `json:"nullable" put:"nullable"`
		Optional *string `json:"optional" put:"optional"`
	}

	serve := func(body string, opts ...putDecodeOptions) (*httptest.ResponseRecorder, sampleReq, bool) {
		var dst sampleReq
		req := httptest.NewRequest(http.MethodPut, "/test", strings.NewReader(body))
		rr := httptest.NewRecorder()
		_, ok := decodePutBody(rr, req, &dst, opts...)
		return rr, dst, ok
	}

	t.Run("non-object and malformed JSON bodies return INVALID_REQUEST_BODY", func(t *testing.T) {
		for _, body := range []string{
			"",
			"null",
			"[]",
			`"text"`,
			"123",
			"{bad",
			`{"name":"a","count":1,"enabled":true,"tags":[],"nullable":null}{}`,
			`{"name":"a","count":1,"enabled":true,"tags":[],"nullable":null} trailing`,
		} {
			rr, _, ok := serve(body)
			require.False(t, ok, "body=%q", body)
			assert.Equal(t, http.StatusBadRequest, rr.Code, "body=%q", body)
			var errResp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
			assert.Equal(t, "INVALID_REQUEST_BODY", errResp.ErrorCode, "body=%q", body)
		}
	})

	t.Run("duplicate and wrong-cased keys return VALIDATION_ERROR with error_field", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			body      string
			wantField string
		}{
			{
				name:      "duplicate required key",
				body:      `{"name":"a","name":"b","count":1,"enabled":true,"tags":[],"nullable":null}`,
				wantField: "/name",
			},
			{
				name:      "wrong-cased required key",
				body:      `{"Name":"a","count":1,"enabled":true,"tags":[],"nullable":null}`,
				wantField: "/name",
			},
			{
				name:      "duplicate nullable key",
				body:      `{"name":"a","count":1,"enabled":true,"tags":[],"nullable":null,"nullable":true}`,
				wantField: "/nullable",
			},
			{
				name:      "duplicate optional key",
				body:      `{"name":"a","count":1,"enabled":true,"tags":[],"nullable":null,"optional":"x","optional":"y"}`,
				wantField: "/optional",
			},
			{
				name:      "wrong-cased optional key",
				body:      `{"name":"a","count":1,"enabled":true,"tags":[],"nullable":null,"Optional":"x"}`,
				wantField: "/optional",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rr, _, ok := serve(tc.body)
				require.False(t, ok)
				assert.Equal(t, http.StatusBadRequest, rr.Code)
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
				assert.Equal(t, tc.wantField, errResp.ErrorField)
			})
		}
	})

	t.Run("required vs nullable null semantics", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			body      string
			wantField string
		}{
			{
				name:      "null on required string",
				body:      `{"name":null,"count":1,"enabled":true,"tags":[],"nullable":null}`,
				wantField: "/name",
			},
			{
				name:      "null on required bool",
				body:      `{"name":"a","count":1,"enabled":null,"tags":[],"nullable":null}`,
				wantField: "/enabled",
			},
			{
				name:      "null on required slice",
				body:      `{"name":"a","count":1,"enabled":true,"tags":null,"nullable":null}`,
				wantField: "/tags",
			},
			{
				name:      "omitted nullable field",
				body:      `{"name":"a","count":1,"enabled":true,"tags":[]}`,
				wantField: "/nullable",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rr, _, ok := serve(tc.body)
				require.False(t, ok)
				assert.Equal(t, http.StatusBadRequest, rr.Code)
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
				assert.Equal(t, tc.wantField, errResp.ErrorField)
			})
		}

		// Valid with explicit null on nullable and omitted optional.
		rr, dst, ok := serve(`{"name":"a","count":0,"enabled":false,"tags":[],"nullable":null}`)
		require.True(t, ok, rr.Body.String())
		assert.Equal(t, "a", dst.Name)
		assert.Nil(t, dst.Nullable)
		assert.Nil(t, dst.Optional)
	})

	t.Run("Tier-2b password and secretKey refusals take precedence over missing required fields", func(t *testing.T) {
		rr, _, ok := serve(`{"password":"secret"}`, putDecodeOptions{refusePassword: true})
		require.False(t, ok)
		assert.Equal(t, http.StatusBadRequest, rr.Code)
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "PASSWORD_FIELD_NOT_ACCEPTED", errResp.ErrorCode)

		rr, _, ok = serve(`{"currentPassword":"secret"}`, putDecodeOptions{refusePassword: true})
		require.False(t, ok)
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "PASSWORD_FIELD_NOT_ACCEPTED", errResp.ErrorCode)

		rr, _, ok = serve(`{"secretKey":"JBSWY3DPEHPK3PXP"}`, putDecodeOptions{refuseSecretKey: true})
		require.False(t, ok)
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "SECRET_KEY_NOT_ACCEPTED", errResp.ErrorCode)
	})
}

// TestPutEndpoints_EachRefusesOmittedRequiredFields invokes every PUT handler in the API with an
// empty object (or minimal body omitting a required field) and asserts 400 + exact error_code +
// exact RFC 6901 error_field, with zero database writes and zero audit events (#1318).
func TestPutEndpoints_EachRefusesOmittedRequiredFields(t *testing.T) {
	defaultSettings := func() *record.Settings {
		return &record.Settings{
			ID:                     1,
			AppName:                "Acme",
			Issuer:                 "https://auth.example.com",
			PasswordPolicy:         record.PasswordPolicyLow,
			PKCERequired:           true,
			AccountDeletionEnabled: true,
			AccountHubEnabled:      true,
			SignInMethodsLevel1:    `["pwd"]`,
			SignInMethodsLevel2:    `["otp"]`,
			SignInIdentifier:       "email_or_username",
			SMTPEnabled:            true,
		}
	}

	makeAdminReq := func(target, body string, pathParams map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodPut, target, strings.NewReader(body))
		r = r.WithContext(reqctx.WithSettings(r.Context(), defaultSettings()))
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage", "sub": "caller-sub"})
		for k, v := range pathParams {
			r.SetPathValue(k, v)
		}
		return r
	}

	makeAccountReq := func(target, body string) *http.Request {
		r := httptest.NewRequest(http.MethodPut, target, strings.NewReader(body))
		r = r.WithContext(reqctx.WithSettings(r.Context(), defaultSettings()))
		r = setTokenContextWithClaims(r, map[string]interface{}{"scope": "authserver:manage-account", "sub": "user-sub"})
		return r
	}

	idVal := inputvalidation.NewIdentifierValidator()

	cases := []struct {
		name      string
		wantCode  string
		wantField string
		serve     func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder
	}{
		// Settings PUTs
		{
			name: "PUT /api/v1/admin/settings/general", wantCode: i18n.ErrCodeSettingsGeneralAppNameRequired, wantField: "/appName",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsGeneralPut(db, al, "https://auth.example.com").ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/general", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/email", wantCode: "VALIDATION_ERROR", wantField: "/smtpEnabled",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsEmailPut(db, accountvalidation.NewEmailValidator(nil), al, testDataCipher).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/email", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/sessions", wantCode: "VALIDATION_ERROR", wantField: "/userSessionIdleTimeoutInSeconds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsSessionsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/sessions", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/tokens", wantCode: "VALIDATION_ERROR", wantField: "/tokenExpirationInSeconds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsTokensPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/tokens", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/audit-logs", wantCode: "VALIDATION_ERROR", wantField: "/auditLogsInConsoleEnabled",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsAuditLogsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/audit-logs", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/remember-browser", wantCode: i18n.ErrCodeSettingsRememberBrowserEnabledRequired, wantField: "/enabled",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsRememberBrowserPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/remember-browser", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/turnstile", wantCode: "VALIDATION_ERROR", wantField: "/turnstileEnabled",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsTurnstilePut(db, al, testDataCipher, nil).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/turnstile", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/sign-in-methods", wantCode: i18n.ErrCodeSettingsSignInMethodsLevelRequired, wantField: "/level1",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsSignInMethodsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/sign-in-methods", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/sign-in-identifier", wantCode: "VALIDATION_ERROR", wantField: "/signInIdentifier",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsSignInIdentifierPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/sign-in-identifier", `{}`, nil))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/settings/new-user-defaults", wantCode: "VALIDATION_ERROR", wantField: "/roleIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleSettingsNewUserDefaultsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/settings/new-user-defaults", `{}`, nil))
				return rr
			},
		},

		// Account PUTs
		{
			name: "PUT /api/v1/account/profile", wantCode: "VALIDATION_ERROR", wantField: "/username",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleAccountProfilePut(db, accountvalidation.NewProfileValidator(db), al).ServeHTTP(rr, makeAccountReq("/api/v1/account/profile", `{}`))
				return rr
			},
		},
		{
			name: "PUT /api/v1/account/address", wantCode: "VALIDATION_ERROR", wantField: "/addressLine1",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleAccountAddressPut(db, accountvalidation.NewAddressValidator(), al).ServeHTTP(rr, makeAccountReq("/api/v1/account/address", `{}`))
				return rr
			},
		},
		{
			name: "PUT /api/v1/account/phone", wantCode: "VALIDATION_ERROR", wantField: "/phoneCountryUniqueId",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleAccountPhonePut(db, accountvalidation.NewPhoneValidator(), al).ServeHTTP(rr, makeAccountReq("/api/v1/account/phone", `{}`))
				return rr
			},
		},
		{
			name: "PUT /api/v1/account/email", wantCode: "validator.email.required", wantField: "/email",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleAccountEmailPut(handlersmocks.NewPageRenderer(t), db, accountvalidation.NewEmailValidator(db), nil, al, testDataCipher).ServeHTTP(rr, makeAccountReq("/api/v1/account/email", `{}`))
				return rr
			},
		},
		{
			name: "PUT /api/v1/account/password", wantCode: "VALIDATION_ERROR", wantField: "/newPassword",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleAccountPasswordPut(db, accountvalidation.NewPasswordValidator(), al, nil, nil).ServeHTTP(rr, makeAccountReq("/api/v1/account/password", `{}`))
				return rr
			},
		},
		{
			name: "PUT /api/v1/account/otp", wantCode: "VALIDATION_ERROR", wantField: "/enabled",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleAccountOTPPut(db, al, testDataCipher, nil).ServeHTTP(rr, makeAccountReq("/api/v1/account/otp", `{}`))
				return rr
			},
		},
		{
			name: "PUT /api/v1/account/username", wantCode: "VALIDATION_ERROR", wantField: "/username",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleAccountIdentifierChange(db, al, nil).ServeHTTP(rr, makeAccountReq("/api/v1/account/username", `{}`))
				return rr
			},
		},

		// User PUTs
		{
			name: "PUT /api/v1/admin/users/{id}/profile", wantCode: "VALIDATION_ERROR", wantField: "/username",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserProfilePut(db, accountvalidation.NewProfileValidator(db), al, nil).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/profile", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/address", wantCode: "VALIDATION_ERROR", wantField: "/addressLine1",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserAddressPut(db, accountvalidation.NewAddressValidator(), al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/address", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/phone", wantCode: "VALIDATION_ERROR", wantField: "/phoneCountryUniqueId",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserPhonePut(db, accountvalidation.NewPhoneValidator(), al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/phone", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/email", wantCode: "validator.email.required", wantField: "/email",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserEmailPut(db, accountvalidation.NewEmailValidator(db), al, nil).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/email", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/password", wantCode: i18n.ErrCodeUserNewPasswordRequired, wantField: "/newPassword",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserPasswordPut(db, accountvalidation.NewPasswordValidator(), al, nil, nil).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/password", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/otp", wantCode: "VALIDATION_ERROR", wantField: "/enabled",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserOTPPut(db, al, nil).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/otp", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/enabled", wantCode: "VALIDATION_ERROR", wantField: "/enabled",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserEnabledPut(db, al, nil).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/enabled", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/permissions", wantCode: "VALIDATION_ERROR", wantField: "/permissionIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserPermissionsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/permissions", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/groups", wantCode: "VALIDATION_ERROR", wantField: "/groupIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserGroupsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/groups", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/users/{id}/roles", wantCode: "VALIDATION_ERROR", wantField: "/roleIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserRolesPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/users/5/roles", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/user-attributes/{id}", wantCode: "VALIDATION_ERROR", wantField: "/value",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetUserAttributeByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.UserAttribute{ID: 5, UserID: 7}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleUserAttributeUpdatePut(db, idVal, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/user-attributes/5", `{"key":"tier"}`, map[string]string{"id": "5"}))
				return rr
			},
		},

		// Groups, Resources, Permissions, Roles PUTs
		{
			name: "PUT /api/v1/admin/groups/{id}", wantCode: i18n.ErrCodeGroupIdentifierRequired, wantField: "/groupIdentifier",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Group{ID: 5, GroupIdentifier: "g"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleGroupUpdatePut(db, idVal, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/groups/5", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/groups/{id}/permissions", wantCode: "VALIDATION_ERROR", wantField: "/permissionIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Group{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleGroupPermissionsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/groups/5/permissions", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/groups/{id}/roles", wantCode: "VALIDATION_ERROR", wantField: "/roleIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetGroupByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Group{ID: 5}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleGroupRolesPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/groups/5/roles", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/group-attributes/{id}", wantCode: "VALIDATION_ERROR", wantField: "/value",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetGroupAttributeByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.GroupAttribute{ID: 5, GroupID: 9}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleGroupAttributeUpdatePut(db, idVal, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/group-attributes/5", `{"key":"tier"}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/resources/{id}", wantCode: i18n.ErrCodeResourceIdentifierRequired, wantField: "/resourceIdentifier",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Resource{ID: 5, ResourceIdentifier: "res"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleResourceUpdatePut(db, idVal, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/resources/5", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/resources/{resourceId}/permissions", wantCode: "VALIDATION_ERROR", wantField: "/permissions",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetResourceByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Resource{ID: 5, ResourceIdentifier: "res"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleResourcePermissionsPut(db, idVal, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/resources/5/permissions", `{}`, map[string]string{"resourceId": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/roles/{id}", wantCode: i18n.ErrCodeRoleIdentifierRequired, wantField: "/roleIdentifier",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "r"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleRoleUpdatePut(db, idVal, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/roles/5", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/roles/{id}/permissions", wantCode: "VALIDATION_ERROR", wantField: "/permissionIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Role{ID: 5, RoleIdentifier: "r"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleRolePermissionsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/roles/5/permissions", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},

		// Legal docs, Brands, Email templates PUTs
		{
			name: "PUT /api/v1/admin/legal-documents/{id}/draft", wantCode: i18n.ErrCodeLegalDocumentTitleRequired, wantField: "/title",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleLegalDocumentDraftPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/legal-documents/1/draft", `{}`, map[string]string{"id": "1"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/legal-documents/{id}/apps", wantCode: "VALIDATION_ERROR", wantField: "/appliesTo",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetLegalDocumentByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.LegalDocument{ID: 1}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleLegalDocumentAppsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/legal-documents/1/apps", `{}`, map[string]string{"id": "1"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/brands/{id}", wantCode: i18n.ErrCodeBrandNameRequired, wantField: "/name",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(storedBrand(5, "Acme", record.BrandAppearanceAuto, "blueberry"), nil).Maybe()
				rr := httptest.NewRecorder()
				HandleBrandUpdatePut(db, al, "https://auth.example.com").ServeHTTP(rr, makeAdminReq("/api/v1/admin/brands/5", `{}`, map[string]string{"id": "5"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/email-templates/{email}/{language}", wantCode: i18n.ErrCodeEmailTemplateSubjectRequired, wantField: "/subject",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				HandleEmailTemplatePut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/email-templates/password_reset_link/en", `{}`, map[string]string{"email": "password_reset_link", "language": "en"}))
				return rr
			},
		},

		// Client PUTs (17 endpoints)
		{
			name: "PUT /api/v1/admin/clients/{id}", wantCode: i18n.ErrCodeClientIdentifierRequired, wantField: "/clientIdentifier",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientUpdatePut(db, idVal, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/authentication", wantCode: "VALIDATION_ERROR", wantField: "/isPublic",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientAuthenticationPut(db, al, testDataCipher).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/authentication", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/oauth2-flows", wantCode: "VALIDATION_ERROR", wantField: "/authorizationCodeEnabled",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientOAuth2FlowsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/oauth2-flows", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/redirect-uris", wantCode: "VALIDATION_ERROR", wantField: "/redirectURIs",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app", AuthorizationCodeEnabled: true}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientRedirectURIsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/redirect-uris", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/post-logout-redirect-uris", wantCode: "VALIDATION_ERROR", wantField: "/postLogoutRedirectURIs",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app", AuthorizationCodeEnabled: true}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientPostLogoutRedirectURIsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/post-logout-redirect-uris", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/account-return-uris", wantCode: "VALIDATION_ERROR", wantField: "/accountReturnURIs",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app", AuthorizationCodeEnabled: true}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientAccountReturnURIsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/account-return-uris", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/web-origins", wantCode: "VALIDATION_ERROR", wantField: "/webOrigins",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientWebOriginsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/web-origins", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/tokens", wantCode: "VALIDATION_ERROR", wantField: "/tokenExpirationInSeconds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientTokensPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/tokens", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/dpop", wantCode: i18n.ErrCodeClientDPoPBoundAccessTokensRequired, wantField: "/dpopBoundAccessTokens",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientDPoPPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/dpop", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/backchannel-logout", wantCode: i18n.ErrCodeClientBackchannelLogoutSessionRequiredRequired, wantField: "/backchannelLogoutSessionRequired",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientBackchannelLogoutPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/backchannel-logout", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/administrative-scopes", wantCode: i18n.ErrCodeClientAdministrativeScopesAllowedRequired, wantField: "/allowed",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientAdministrativeScopesPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/administrative-scopes", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/trusted-first-party", wantCode: i18n.ErrCodeClientTrustedFirstPartyRequired, wantField: "/trustedFirstParty",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientTrustedFirstPartyPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/trusted-first-party", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/brand", wantCode: i18n.ErrCodeClientBrandIDRequired, wantField: "/brandId",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientBrandPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/brand", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/permissions", wantCode: "VALIDATION_ERROR", wantField: "/permissionIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientPermissionsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/permissions", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/groups", wantCode: "VALIDATION_ERROR", wantField: "/groupIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientGroupsPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/groups", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/roles", wantCode: "VALIDATION_ERROR", wantField: "/roleIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientRolesPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/roles", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
		{
			name: "PUT /api/v1/admin/clients/{id}/introspection-resources", wantCode: "VALIDATION_ERROR", wantField: "/resourceIds",
			serve: func(t *testing.T, db *datamocks.Database, al *handlersmocks.AuditLogger) *httptest.ResponseRecorder {
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()
				rr := httptest.NewRecorder()
				HandleClientIntrospectionResourcesPut(db, al).ServeHTTP(rr, makeAdminReq("/api/v1/admin/clients/7/introspection-resources", `{}`, map[string]string{"id": "7"}))
				return rr
			},
		},
	}

	// Every PUT the spec documents, and so every one the router serves, has its row: an endpoint
	// added without one could decode its body some other way and reset what a caller leaves out.
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	require.NoError(t, yaml.Unmarshal(web.OpenAPISpec(), &spec))
	var documented, covered []string
	for path, operations := range spec.Paths {
		if _, ok := operations["put"]; ok {
			documented = append(documented, "PUT "+path)
		}
	}
	for _, tc := range cases {
		covered = append(covered, tc.name)
	}
	require.ElementsMatch(t, documented, covered, "the table holds each PUT operation of openapi.yaml, once")

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			al := handlersmocks.NewAuditLogger(t)
			rr := tc.serve(t, db, al)

			require.Equal(t, http.StatusBadRequest, rr.Code, "body=%s", rr.Body.String())
			var errResp api.ErrorResponse
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
			assert.Equal(t, tc.wantCode, errResp.ErrorCode)
			assert.Equal(t, tc.wantField, errResp.ErrorField)
			db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			al.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

// TestPutNullableFields_RequirePresenceAndAcceptNull checks every put:"nullable" field:
// omitting any one is refused 400 with its JSON Pointer; explicit null is accepted.
func TestPutNullableFields_RequirePresenceAndAcceptNull(t *testing.T) {
	t.Run("oauth2-flows 3 nullable fields refuse omission and accept null", func(t *testing.T) {
		for _, field := range []string{"pkceRequired", "implicitGrantEnabled", "resourceOwnerPasswordCredentialsEnabled"} {
			t.Run("omitted "+field, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app"}, nil).Maybe()

				payload := map[string]any{
					"authorizationCodeEnabled":                true,
					"clientCredentialsEnabled":                false,
					"pkceRequired":                            nil,
					"implicitGrantEnabled":                    nil,
					"resourceOwnerPasswordCredentialsEnabled": nil,
				}
				delete(payload, field)
				raw, err := json.Marshal(payload)
				require.NoError(t, err)

				req := clientRequest(http.MethodPut, "/api/v1/admin/clients/7/oauth2-flows", string(raw), "authserver:manage")
				req.SetPathValue("id", "7")
				rr := httptest.NewRecorder()
				HandleClientOAuth2FlowsPut(db, al).ServeHTTP(rr, req)

				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
				assert.Equal(t, "/"+field, errResp.ErrorField)
			})
		}

		// Explicit null on all 3 succeeds.
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		stored := &record.Client{ID: 7, ClientIdentifier: "app"}
		db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
		datamocks.ExpectRunInTransaction(db, tx)
		db.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		db.On("GetClientByID", mock.Anything, tx, int64(7)).Return(stored, nil).Once()
		db.On("UpdateClient", mock.Anything, tx, mock.Anything).Return(nil).Once()
		stubClientResponseLoads(db)
		al.On("Log", mock.Anything, audit.EventUpdatedClientOAuth2Flows, mock.Anything).Return().Once()

		req := clientRequest(http.MethodPut, "/api/v1/admin/clients/7/oauth2-flows",
			`{"authorizationCodeEnabled":true,"clientCredentialsEnabled":false,"pkceRequired":null,"implicitGrantEnabled":null,"resourceOwnerPasswordCredentialsEnabled":null}`,
			"authserver:manage")
		req.SetPathValue("id", "7")
		rr := httptest.NewRecorder()
		HandleClientOAuth2FlowsPut(db, al).ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("client brand brandId refuses omission and accepts null", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		stored := &record.Client{ID: 7, ClientIdentifier: "app"}
		db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Twice()
		datamocks.ExpectRunInTransaction(db, tx)
		expectAdministratorsLock(db, tx)
		db.On("AcquireSettingsRow", mock.Anything, tx, int64(1)).Return(nil).Once()
		db.On("GetClientByIDForUpdate", mock.Anything, tx, int64(7)).Return(stored, nil).Once()
		db.On("SetClientBrand", mock.Anything, tx, int64(7), sql.NullInt64{}).Return(false, nil).Once()
		stubClientResponseLoads(db)

		req := clientRequest(http.MethodPut, "/api/v1/admin/clients/7/brand", `{"brandId":null}`, "authserver:manage")
		req.SetPathValue("id", "7")
		rr := httptest.NewRecorder()
		HandleClientBrandPut(db, al).ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("brand update 7 nullable fields refuse omission and accept null", func(t *testing.T) {
		for _, field := range []string{"palette", "logo", "darkLogo", "favicon", "background", "regularFont", "boldFont"} {
			t.Run("omitted "+field, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				db.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).
					Return(storedBrand(5, "Acme", record.BrandAppearanceAuto, "blueberry"), nil).Maybe()
				body := validBrandBody()
				delete(body, field)
				status, answer := serveBrand(HandleBrandUpdatePut(db, al, brandBaseURL),
					brandRequest(t, http.MethodPut, body, "id", "5"))
				require.Equal(t, http.StatusBadRequest, status, "%v", answer)
				assert.Equal(t, "VALIDATION_ERROR", errorCode(answer))
				assert.Equal(t, "/"+field, answer["error_field"])
			})
		}
	})
}

// TestPutOptionalRoleGroups_AllNullPreservesStoredValues verifies Plan Review R1: sending explicit
// null on all members of an optional role group preserves the stored value, while an incomplete
// group containing an actual replacement or expectation is refused with the missing member's
// error_field.
func TestPutOptionalRoleGroups_AllNullPreservesStoredValues(t *testing.T) {
	cases := []struct {
		name string
		body map[string]any
	}{
		{
			name: "description null alone",
			body: map[string]any{"roleIdentifier": "editors", "expectedRoleIdentifier": "editors", "description": nil},
		},
		{
			name: "expectedDescription null alone",
			body: map[string]any{"roleIdentifier": "editors", "expectedRoleIdentifier": "editors", "expectedDescription": nil},
		},
		{
			name: "both description fields null",
			body: map[string]any{"roleIdentifier": "editors", "expectedRoleIdentifier": "editors", "description": nil, "expectedDescription": nil},
		},
		{
			name: "both token switch pairs null",
			body: map[string]any{
				"roleIdentifier":               "editors",
				"expectedRoleIdentifier":       "editors",
				"includeInIdToken":             nil,
				"expectedIncludeInIdToken":     nil,
				"includeInAccessToken":         nil,
				"expectedIncludeInAccessToken": nil,
			},
		},
		{
			name: "visibility group all null",
			body: map[string]any{
				"roleIdentifier":              "editors",
				"expectedRoleIdentifier":      "editors",
				"visibleToAllClients":         nil,
				"clientIds":                   nil,
				"expectedVisibleToAllClients": nil,
				"expectedClientIds":           nil,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := datamocks.NewDatabase(t)
			al := handlersmocks.NewAuditLogger(t)
			tx := &sql.Tx{}
			stored := &record.Role{
				ID:                   5,
				RoleIdentifier:       "editors",
				Description:          "Keep this description",
				IncludeInIDToken:     true,
				IncludeInAccessToken: true,
				VisibleToAllClients:  false,
			}
			db.On("GetRoleByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(stored, nil).Once()
			db.On("GetRoleByRoleIdentifier", mock.Anything, (*sql.Tx)(nil), "editors").Return(stored, nil).Maybe()
			datamocks.ExpectRunInTransaction(db, tx)
			expectAdministratorsLock(db, tx)
			reloaded := *stored
			db.On("GetRoleByID", mock.Anything, tx, int64(5)).Return(&reloaded, nil).Once()
			db.On("GetRoleByRoleIdentifier", mock.Anything, tx, "editors").Return(&reloaded, nil).Once()
			var written *record.Role
			db.On("UpdateRole", mock.Anything, tx, mock.Anything).Run(func(args mock.Arguments) {
				cp := *args.Get(2).(*record.Role)
				written = &cp
			}).Return(nil).Once()
			db.On("GetRoleVisibleClientsByRoleID", mock.Anything, tx, int64(5)).
				Return([]record.RoleVisibleClient{{RoleID: 5, ClientID: 10}}, nil).Once()
			db.On("CountRoleHolders", mock.Anything, tx, int64(5)).
				Return(record.RoleHolderCounts{}, nil).Once()
			al.On("Log", mock.Anything, audit.EventUpdatedRole, mock.Anything).Return().Once()

			req := newRoleAPIRequest(t, http.MethodPut, "/api/v1/admin/roles/5", tc.body, roleTestManageScope, map[string]string{"id": "5"})
			rr := httptest.NewRecorder()
			HandleRoleUpdatePut(db, inputvalidation.NewIdentifierValidator(), al).ServeHTTP(rr, req)

			require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
			require.NotNil(t, written)
			assert.Equal(t, "Keep this description", written.Description)
			assert.True(t, written.IncludeInIDToken)
			assert.True(t, written.IncludeInAccessToken)
			assert.False(t, written.VisibleToAllClients)
		})
	}
}

// TestPutConditionalFields_RequiredOnlyWhenApplicable verifies conditional PUT fields across
// endpoints: omitted when the condition is inactive, refused with exact error_field when active.
func TestPutConditionalFields_RequiredOnlyWhenApplicable(t *testing.T) {
	t.Run("settings email requires smtp fields only when smtpEnabled is true", func(t *testing.T) {
		for _, tc := range []struct {
			omit      string
			wantCode  string
			wantField string
		}{
			{"smtpHost", i18n.ErrCodeSettingsEmailSMTPHostRequired, "/smtpHost"},
			{"smtpPort", i18n.ErrCodeSettingsEmailSMTPPortRequired, "/smtpPort"},
			{"smtpUsername", "VALIDATION_ERROR", "/smtpUsername"},
			{"smtpEncryption", "VALIDATION_ERROR", "/smtpEncryption"},
			{"smtpFromName", "VALIDATION_ERROR", "/smtpFromName"},
			{"smtpFromEmail", i18n.ErrCodeSettingsEmailSMTPFromEmailRequired, "/smtpFromEmail"},
		} {
			t.Run("smtpEnabled true omitting "+tc.omit, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				payload := map[string]any{
					"smtpEnabled":    true,
					"smtpHost":       "smtp.example.com",
					"smtpPort":       587,
					"smtpUsername":   "",
					"smtpEncryption": "starttls",
					"smtpFromName":   "Acme",
					"smtpFromEmail":  "noreply@example.com",
				}
				delete(payload, tc.omit)
				raw, err := json.Marshal(payload)
				require.NoError(t, err)
				req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/email", bytes.NewReader(raw))
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
				rr := httptest.NewRecorder()
				HandleSettingsEmailPut(db, accountvalidation.NewEmailValidator(nil), al, testDataCipher).ServeHTTP(rr, req)
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantCode, errResp.ErrorCode)
				assert.Equal(t, tc.wantField, errResp.ErrorField)
			})
		}
	})

	t.Run("user email requires email and emailVerified only when remove is false", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			body      string
			wantCode  string
			wantField string
		}{
			{"omitted email when not removing", `{"emailVerified":false}`, "validator.email.required", "/email"},
			{"omitted emailVerified when not removing", `{"email":"a@example.com"}`, "VALIDATION_ERROR", "/emailVerified"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				db.On("GetUserByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.User{ID: 5}, nil).Maybe()
				req := targetRequest(http.MethodPut, "/api/v1/admin/users/5/email", tc.body, "authserver:manage", map[string]string{"id": "5"})
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
				rr := httptest.NewRecorder()
				HandleUserEmailPut(db, accountvalidation.NewEmailValidator(db), al, nil).ServeHTTP(rr, req)
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantCode, errResp.ErrorCode)
				assert.Equal(t, tc.wantField, errResp.ErrorField)
			})
		}
	})

	t.Run("client backchannel-logout requires backchannelLogoutUri unless keepBackchannelLogoutUri is true", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, AuthorizationCodeEnabled: true}, nil).Maybe()
		req := clientRequest(http.MethodPut, "/api/v1/admin/clients/7/backchannel-logout", `{"backchannelLogoutSessionRequired":true}`, "authserver:manage")
		req.SetPathValue("id", "7")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
		rr := httptest.NewRecorder()
		HandleClientBackchannelLogoutPut(db, al).ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeClientBackchannelLogoutURIRequired, errResp.ErrorCode)
		assert.Equal(t, "/backchannelLogoutUri", errResp.ErrorField)
	})

	t.Run("client authentication requires clientSecret for a confidential client", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, ClientIdentifier: "app", IsPublic: true}, nil).Maybe()
		req := clientRequest(http.MethodPut, "/api/v1/admin/clients/7/authentication", `{"isPublic":false}`, "authserver:manage")
		req.SetPathValue("id", "7")
		rr := httptest.NewRecorder()
		HandleClientAuthenticationPut(db, al, testDataCipher).ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		// The refusal an empty or weak secret gets, which the console shows at the field.
		assert.Equal(t, i18n.ErrCodeClientSecretInvalid, errResp.ErrorCode)
		assert.Equal(t, "/clientSecret", errResp.ErrorField)
	})

	t.Run("legal-document apps requires clientIds only when appliesTo is selected", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		db.On("GetLegalDocumentByID", mock.Anything, (*sql.Tx)(nil), int64(1)).Return(&record.LegalDocument{ID: 1}, nil).Maybe()
		req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/legal-documents/1/apps", strings.NewReader(`{"appliesTo":"selected_apps","expectedClientIds":[]}`))
		req.SetPathValue("id", "1")
		req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage"})
		rr := httptest.NewRecorder()
		HandleLegalDocumentAppsPut(db, al).ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
		assert.Equal(t, "/clientIds", errResp.ErrorField)
	})

	t.Run("email template requires buttonLabel only for kinds with a button", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/email-templates/password_reset_link/en",
			strings.NewReader(`{"subject":"Reset","body":"Click"}`))
		req.SetPathValue("email", "password_reset_link")
		req.SetPathValue("language", "en")
		req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage"})
		rr := httptest.NewRecorder()
		HandleEmailTemplatePut(db, al).ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, i18n.ErrCodeEmailTemplateButtonLabelRequired, errResp.ErrorCode)
		assert.Equal(t, "/buttonLabel", errResp.ErrorField)
	})
}

// TestPutOptionalActionSwitches_RejectDuplicateAndWrongCase verifies that optional action switches
// cannot slip past strict key uniqueness and exact-case checks to suppress conditional required-field
// validation or trigger destructive actions (Code Review R2, #1318).
func TestPutOptionalActionSwitches_RejectDuplicateAndWrongCase(t *testing.T) {
	t.Run("user email rejects duplicate and wrong-cased remove switch", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"duplicate mixed-case remove", `{"remove":false,"Remove":true}`},
			{"wrong-cased remove", `{"Remove":true}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				req := targetRequest(http.MethodPut, "/api/v1/admin/users/5/email", tc.body, "authserver:manage", map[string]string{"id": "5"})
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
				rr := httptest.NewRecorder()
				HandleUserEmailPut(db, accountvalidation.NewEmailValidator(db), al, nil).ServeHTTP(rr, req)
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
				assert.Equal(t, "/remove", errResp.ErrorField)
				db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
				al.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
			})
		}
	})

	t.Run("settings email rejects wrong-cased clearSmtpPassword", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/email",
			strings.NewReader(`{"smtpEnabled":false,"ClearSmtpPassword":true}`))
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
		rr := httptest.NewRecorder()
		HandleSettingsEmailPut(db, accountvalidation.NewEmailValidator(nil), al, testDataCipher).ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
		assert.Equal(t, "/clearSmtpPassword", errResp.ErrorField)
		db.AssertNotCalled(t, "UpdateSettings", mock.Anything, mock.Anything, mock.Anything)
		al.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("settings turnstile rejects wrong-cased clearTurnstileSecretKey", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/turnstile",
			strings.NewReader(`{"turnstileEnabled":false,"turnstileSiteKey":"","ClearTurnstileSecretKey":true}`))
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
		rr := httptest.NewRecorder()
		HandleSettingsTurnstilePut(db, al, testDataCipher, nil).ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
		assert.Equal(t, "/clearTurnstileSecretKey", errResp.ErrorField)
		db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		al.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("client backchannel-logout rejects wrong-cased keepBackchannelLogoutUri", func(t *testing.T) {
		db := datamocks.NewDatabase(t)
		al := handlersmocks.NewAuditLogger(t)
		db.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(&record.Client{ID: 7, AuthorizationCodeEnabled: true}, nil).Maybe()
		req := clientRequest(http.MethodPut, "/api/v1/admin/clients/7/backchannel-logout",
			`{"backchannelLogoutSessionRequired":false,"KeepBackchannelLogoutUri":true}`, "authserver:manage")
		req.SetPathValue("id", "7")
		req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
		rr := httptest.NewRecorder()
		HandleClientBackchannelLogoutPut(db, al).ServeHTTP(rr, req)
		require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
		var errResp api.ErrorResponse
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		assert.Equal(t, "VALIDATION_ERROR", errResp.ErrorCode)
		assert.Equal(t, "/keepBackchannelLogoutUri", errResp.ErrorField)
		db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
		al.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

// TestPutRequiredFieldCompatibility_PreservesExistingErrorCodes verifies that endpoints with
// pre-existing conditional required-field catalog codes keep those codes (and gain error_field)
// when their condition holds, while returning VALIDATION_ERROR when the condition does not hold
// (Code Review R3, #1318).
func TestPutRequiredFieldCompatibility_PreservesExistingErrorCodes(t *testing.T) {
	t.Run("brand update preserves conditional required-field codes", func(t *testing.T) {
		baseBody := func() map[string]any {
			return map[string]any{
				"name":          "Acme",
				"appearance":    "auto",
				"theme":         "goiabada",
				"corners":       "rounded",
				"font":          "system",
				"backgroundFit": "cover",
				"hideAppName":   false,
				"logo":          nil,
				"darkLogo":      nil,
				"favicon":       nil,
				"background":    nil,
				"regularFont":   nil,
				"boldFont":      nil,
				"footerLinks":   []any{},
				"supportEmail":  "",
				"supportUrl":    "",
				"supportPhone":  "",
				"palette":       nil,
				"customCss":     "",
			}
		}

		for _, tc := range []struct {
			name      string
			mutate    func(map[string]any)
			wantCode  string
			wantField string
		}{
			{
				name: "custom theme omitting palette keeps palette_required",
				mutate: func(m map[string]any) {
					m["theme"] = "custom"
					delete(m, "palette")
				},
				wantCode:  i18n.ErrCodeBrandPaletteRequired,
				wantField: "/palette",
			},
			{
				name: "built-in theme omitting palette returns VALIDATION_ERROR",
				mutate: func(m map[string]any) {
					delete(m, "palette")
				},
				wantCode:  "VALIDATION_ERROR",
				wantField: "/palette",
			},
			{
				name: "darkLogo set omitting logo keeps dark_logo_logo_required",
				mutate: func(m map[string]any) {
					m["darkLogo"] = map[string]any{"id": 2}
					delete(m, "logo")
				},
				wantCode:  i18n.ErrCodeBrandDarkLogoLogoRequired,
				wantField: "/logo",
			},
			{
				name: "uploaded font omitting regularFont keeps uploaded_font_regular_required",
				mutate: func(m map[string]any) {
					m["font"] = "uploaded"
					delete(m, "regularFont")
				},
				wantCode:  i18n.ErrCodeBrandUploadedFontRegularRequired,
				wantField: "/regularFont",
			},
			{
				name: "boldFont set omitting regularFont keeps bold_font_regular_required",
				mutate: func(m map[string]any) {
					m["boldFont"] = map[string]any{"id": 3}
					delete(m, "regularFont")
				},
				wantCode:  i18n.ErrCodeBrandBoldFontRegularRequired,
				wantField: "/regularFont",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				db.On("GetBrandByID", mock.Anything, (*sql.Tx)(nil), int64(5)).Return(&record.Brand{ID: 5, Name: "Acme"}, nil).Once()
				body := baseBody()
				tc.mutate(body)
				status, answer := serveBrand(HandleBrandUpdatePut(db, al, brandBaseURL),
					brandRequest(t, http.MethodPut, body, "id", "5"))
				require.Equal(t, http.StatusBadRequest, status, "%v", answer)
				assert.Equal(t, tc.wantCode, errorCode(answer))
				assert.Equal(t, tc.wantField, answer["error_field"])
			})
		}
	})

	t.Run("settings turnstile preserves site_key_required when enabled", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			body      string
			wantCode  string
			wantField string
		}{
			{"enabled omitting siteKey", `{"turnstileEnabled":true}`, i18n.ErrCodeSettingsTurnstileSiteKeyRequired, "/turnstileSiteKey"},
			{"enabled with null siteKey", `{"turnstileEnabled":true,"turnstileSiteKey":null}`, i18n.ErrCodeSettingsTurnstileSiteKeyRequired, "/turnstileSiteKey"},
			{"disabled omitting siteKey", `{"turnstileEnabled":false}`, "VALIDATION_ERROR", "/turnstileSiteKey"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				req := httptest.NewRequest(http.MethodPut, "/api/v1/admin/settings/turnstile", strings.NewReader(tc.body))
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
				rr := httptest.NewRecorder()
				HandleSettingsTurnstilePut(db, al, testDataCipher, nil).ServeHTTP(rr, req)
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantCode, errResp.ErrorCode)
				assert.Equal(t, tc.wantField, errResp.ErrorField)
			})
		}
	})

	t.Run("account and admin user phone preserve pair required codes", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			body      string
			wantCode  string
			wantField string
		}{
			{"country set omitting number", `{"phoneCountryUniqueId":"BRA_0"}`, i18n.ErrCodePhoneNumberRequired, "/phoneNumber"},
			{"country set with null number", `{"phoneCountryUniqueId":"BRA_0","phoneNumber":null}`, i18n.ErrCodePhoneNumberRequired, "/phoneNumber"},
			{"number set omitting country", `{"phoneNumber":"11999999999"}`, i18n.ErrCodePhoneCountryRequired, "/phoneCountryUniqueId"},
			{"number set with null country", `{"phoneCountryUniqueId":null,"phoneNumber":"11999999999"}`, i18n.ErrCodePhoneCountryRequired, "/phoneCountryUniqueId"},
			{"both omitted", `{}`, "VALIDATION_ERROR", "/phoneCountryUniqueId"},
		} {
			t.Run("account "+tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				req := httptest.NewRequest(http.MethodPut, "/api/v1/account/phone", strings.NewReader(tc.body))
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
				req = setTokenContextWithClaims(req, map[string]interface{}{"scope": "authserver:manage-account", "sub": "user-sub"})
				rr := httptest.NewRecorder()
				HandleAccountPhonePut(db, accountvalidation.NewPhoneValidator(), al).ServeHTTP(rr, req)
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantCode, errResp.ErrorCode)
				assert.Equal(t, tc.wantField, errResp.ErrorField)
			})

			t.Run("admin "+tc.name, func(t *testing.T) {
				db := datamocks.NewDatabase(t)
				al := handlersmocks.NewAuditLogger(t)
				req := targetRequest(http.MethodPut, "/api/v1/admin/users/5/phone", tc.body, "authserver:manage", map[string]string{"id": "5"})
				req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{ID: 1}))
				rr := httptest.NewRecorder()
				HandleUserPhonePut(db, accountvalidation.NewPhoneValidator(), al).ServeHTTP(rr, req)
				require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
				var errResp api.ErrorResponse
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
				assert.Equal(t, tc.wantCode, errResp.ErrorCode)
				assert.Equal(t, tc.wantField, errResp.ErrorField)
			})
		}
	})
}
