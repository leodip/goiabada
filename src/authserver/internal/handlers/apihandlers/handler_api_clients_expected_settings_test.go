package apihandlers

import (
	"context"
	"database/sql"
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
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/inputvalidation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

func putClientRawRequest(body, scope string) *http.Request {
	return targetRequest(http.MethodPut, "/api/v1/admin/clients/7", body, scope, map[string]string{"id": "7"})
}

func decodeClientErrorEnvelope(t *testing.T, rr *httptest.ResponseRecorder) (code, description, field string) {
	t.Helper()
	var env map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &env), "body=%s", rr.Body.String())
	if v, ok := env["error_code"].(string); ok {
		code = v
	}
	if v, ok := env["error_description"].(string); ok {
		description = v
	}
	if v, ok := env["error_field"].(string); ok {
		field = v
	}
	return code, description, field
}

func expectedClientSettingsFromRecord(c *record.Client) *api.ExpectedClientSettings {
	return &api.ExpectedClientSettings{
		DisabledSignInMethods:    []string{},
		ClientIdentifier:         c.ClientIdentifier,
		Description:              c.Description,
		WebsiteURL:               c.WebsiteURL,
		PrivacyPolicyURL:         c.PrivacyPolicyURL,
		TermsOfServiceURL:        c.TermsOfServiceURL,
		DisplayName:              c.DisplayName,
		Enabled:                  c.Enabled,
		ConsentRequired:          c.ConsentRequired,
		RememberConsent:          c.RememberConsent,
		ShowLogo:                 c.ShowLogo,
		ShowDisplayName:          c.ShowDisplayName,
		ShowDescription:          c.ShowDescription,
		ShowWebsiteURL:           c.ShowWebsiteURL,
		DefaultACRLevel:          string(c.DefaultACRLevel),
		AllowRememberedBrowser:   c.AllowRememberedBrowser,
		IsPublic:                 c.IsPublic,
		AuthorizationCodeEnabled: c.AuthorizationCodeEnabled,
	}
}

func withExpectedClientSettingsJSON(rawObj string, expected *record.Client) string {
	b, err := json.Marshal(expectedClientSettingsFromRecord(expected))
	if err != nil {
		panic(err)
	}
	defaults := []struct {
		key string
		val string
	}{
		{"description", `""`},
		{"websiteUrl", `""`},
		{"privacyPolicyUrl", `""`},
		{"termsOfServiceUrl", `""`},
		{"displayName", `""`},
		{"enabled", `false`},
		{"consentRequired", `false`},
		{"showLogo", `false`},
		{"showDisplayName", `false`},
		{"showDescription", `false`},
		{"showWebsiteUrl", `false`},
	}
	var extras []string
	for _, d := range defaults {
		if !strings.Contains(rawObj, `"`+d.key+`"`) {
			extras = append(extras, `"`+d.key+`":`+d.val)
		}
	}
	extras = append(extras, `"expectedSettings":`+string(b))
	trimmed := strings.TrimSpace(rawObj)
	if trimmed == "{}" {
		return `{` + strings.Join(extras, ",") + `}`
	}
	return trimmed[:len(trimmed)-1] + `,` + strings.Join(extras, ",") + `}`
}

func validClientExpectedMap(c *record.Client) map[string]any {
	return map[string]any{
		"clientIdentifier":         c.ClientIdentifier,
		"description":              c.Description,
		"websiteUrl":               c.WebsiteURL,
		"privacyPolicyUrl":         c.PrivacyPolicyURL,
		"termsOfServiceUrl":        c.TermsOfServiceURL,
		"displayName":              c.DisplayName,
		"enabled":                  c.Enabled,
		"consentRequired":          c.ConsentRequired,
		"rememberConsent":          c.RememberConsent,
		"showLogo":                 c.ShowLogo,
		"showDisplayName":          c.ShowDisplayName,
		"showDescription":          c.ShowDescription,
		"showWebsiteUrl":           c.ShowWebsiteURL,
		"defaultAcrLevel":          string(c.DefaultACRLevel),
		"allowRememberedBrowser":   c.AllowRememberedBrowser,
		"disabledSignInMethods":    []string{},
		"isPublic":                 c.IsPublic,
		"authorizationCodeEnabled": c.AuthorizationCodeEnabled,
	}
}

func sampleStoredClient() *record.Client {
	return &record.Client{
		ID:                       7,
		ClientIdentifier:         "portal-app",
		Description:              "Sales\r\nSupport",
		WebsiteURL:               "https://portal.example",
		PrivacyPolicyURL:         "https://portal.example/privacy",
		TermsOfServiceURL:        "https://portal.example/terms",
		DisplayName:              "Portal",
		Enabled:                  true,
		ConsentRequired:          false,
		RememberConsent:          true,
		ShowLogo:                 true,
		ShowDisplayName:          true,
		ShowDescription:          false,
		ShowWebsiteURL:           true,
		DefaultACRLevel:          record.ACRLevel2Optional,
		AllowRememberedBrowser:   true,
		IsPublic:                 false,
		AuthorizationCodeEnabled: true,
	}
}

func marshalClientPutBody(t *testing.T, base *record.Client, expected map[string]any) string {
	t.Helper()
	body := map[string]any{
		"clientIdentifier":       base.ClientIdentifier,
		"description":            "Updated description",
		"websiteUrl":             base.WebsiteURL,
		"privacyPolicyUrl":       base.PrivacyPolicyURL,
		"termsOfServiceUrl":      base.TermsOfServiceURL,
		"displayName":            base.DisplayName,
		"enabled":                base.Enabled,
		"consentRequired":        base.ConsentRequired,
		"showLogo":               base.ShowLogo,
		"showDisplayName":        base.ShowDisplayName,
		"showDescription":        base.ShowDescription,
		"showWebsiteUrl":         base.ShowWebsiteURL,
		"defaultAcrLevel":        string(base.DefaultACRLevel),
		"allowRememberedBrowser": base.AllowRememberedBrowser,
	}
	if expected != nil {
		body["expectedSettings"] = expected
	}
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return string(b)
}

func TestHandleClientUpdatePut_ExpectedSettingsParsingRefusals(t *testing.T) {
	stored := sampleStoredClient()

	expectedKeys := []struct {
		key       string
		wrongType any
	}{
		{"clientIdentifier", 123},
		{"description", false},
		{"websiteUrl", 45},
		{"privacyPolicyUrl", []string{}},
		{"termsOfServiceUrl", map[string]any{}},
		{"displayName", true},
		{"enabled", "true"},
		{"consentRequired", 1},
		{"rememberConsent", "false"},
		{"showLogo", 0},
		{"showDisplayName", "yes"},
		{"showDescription", []any{}},
		{"showWebsiteUrl", map[string]any{}},
		{"defaultAcrLevel", 2},
		{"allowRememberedBrowser", "true"},
		{"disabledSignInMethods", "pwd"},
		{"isPublic", 0},
		{"authorizationCodeEnabled", "true"},
	}

	type testCase struct {
		name      string
		body      string
		wantField string
	}

	const clientRequiredPrefix = `"clientIdentifier":"portal-app","description":"Updated","websiteUrl":"","privacyPolicyUrl":"","termsOfServiceUrl":"","displayName":"","enabled":false,"consentRequired":false,"showLogo":false,"showDisplayName":false,"showDescription":false,"showWebsiteUrl":false,`
	cases := []testCase{
		{
			name:      "legacy body missing expectedSettings",
			body:      marshalClientPutBody(t, stored, nil),
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is null",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":null}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is a string",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":"portal-app"}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is an array",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":[]}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is repeated",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":{},"expectedSettings":{}}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "expectedSettings is ambiguously spelled",
			body:      `{` + clientRequiredPrefix + `"ExpectedSettings":{}}`,
			wantField: "/expectedSettings",
		},
		{
			name:      "empty expectedSettings object",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":{}}`,
			wantField: "/expectedSettings/clientIdentifier",
		},
	}

	for _, ek := range expectedKeys {
		missing := validClientExpectedMap(stored)
		delete(missing, ek.key)
		body := marshalClientPutBody(t, stored, missing)
		if ek.key == "disabledSignInMethods" {
			// An explicit replacement, even [], must supply its baseline.
			body = `{"disabledSignInMethods":[],` + body[1:]
		}
		cases = append(cases, testCase{
			name:      "missing expectedSettings." + ek.key,
			body:      body,
			wantField: "/expectedSettings/" + ek.key,
		})

		nulled := validClientExpectedMap(stored)
		nulled[ek.key] = nil
		cases = append(cases, testCase{
			name:      "null expectedSettings." + ek.key,
			body:      marshalClientPutBody(t, stored, nulled),
			wantField: "/expectedSettings/" + ek.key,
		})

		wrong := validClientExpectedMap(stored)
		wrong[ek.key] = ek.wrongType
		cases = append(cases, testCase{
			name:      "wrong type expectedSettings." + ek.key,
			body:      marshalClientPutBody(t, stored, wrong),
			wantField: "/expectedSettings/" + ek.key,
		})
	}

	// Repeated, ambiguously spelled, and unsupported keys inside expectedSettings.
	validExpJSON, err := json.Marshal(validClientExpectedMap(stored))
	require.NoError(t, err)
	rawExp := string(validExpJSON)
	cases = append(cases,
		testCase{
			name:      "repeated key inside expectedSettings",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":` + rawExp[:len(rawExp)-1] + `,"description":"Sales\r\nSupport"}}`,
			wantField: "/expectedSettings/description",
		},
		testCase{
			name:      "ambiguously spelled key inside expectedSettings",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":` + rawExp[:len(rawExp)-1] + `,"IsPublic":false}}`,
			wantField: "/expectedSettings/isPublic",
		},
		testCase{
			name:      "unsupported brandId key inside expectedSettings",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":` + rawExp[:len(rawExp)-1] + `,"brandId":null}}`,
			wantField: "/expectedSettings/brandId",
		},
		testCase{
			name:      "unsupported administrativeScopesAllowed key inside expectedSettings",
			body:      `{` + clientRequiredPrefix + `"expectedSettings":` + rawExp[:len(rawExp)-1] + `,"administrativeScopesAllowed":false}}`,
			wantField: "/expectedSettings/administrativeScopesAllowed",
		},
	)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()

			req := putClientRawRequest(tc.body, "authserver:manage")
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusBadRequest, rr.Code, "body=%s", rr.Body.String())
			code, _, field := decodeClientErrorEnvelope(t, rr)
			assert.Equal(t, "VALIDATION_ERROR", code)
			assert.Equal(t, tc.wantField, field)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}

	t.Run("malformed JSON remains INVALID_REQUEST_BODY", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()

		req := putClientRawRequest(`{"clientIdentifier":"portal-app"`, "authserver:manage")
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code)
		code, _, field := decodeClientErrorEnvelope(t, rr)
		assert.Equal(t, "INVALID_REQUEST_BODY", code)
		assert.Empty(t, field)
	})
}

func TestHandleClientUpdatePut_ExpectedSettingsMismatchReturns409ForEveryField(t *testing.T) {
	base := sampleStoredClient()

	mutations := []struct {
		name   string
		mutate func(c *record.Client)
	}{
		{"clientIdentifier", func(c *record.Client) { c.ClientIdentifier = "portal-renamed" }},
		{"description", func(c *record.Client) { c.Description = "Sales\nSupport" }},
		{"websiteUrl", func(c *record.Client) { c.WebsiteURL = "https://other.example" }},
		{"privacyPolicyUrl", func(c *record.Client) { c.PrivacyPolicyURL = "" }},
		{"termsOfServiceUrl", func(c *record.Client) { c.TermsOfServiceURL = "https://other.example/tos" }},
		{"displayName", func(c *record.Client) { c.DisplayName = "Other Portal" }},
		{"enabled", func(c *record.Client) { c.Enabled = false }},
		{"consentRequired", func(c *record.Client) { c.ConsentRequired = true }},
		{"rememberConsent", func(c *record.Client) { c.RememberConsent = false }},
		{"showLogo", func(c *record.Client) { c.ShowLogo = false }},
		{"showDisplayName", func(c *record.Client) { c.ShowDisplayName = false }},
		{"showDescription", func(c *record.Client) { c.ShowDescription = true }},
		{"showWebsiteUrl", func(c *record.Client) { c.ShowWebsiteURL = false }},
		{"defaultAcrLevel", func(c *record.Client) { c.DefaultACRLevel = record.ACRLevel1 }},
		{"disabledSignInMethods", func(c *record.Client) { c.DisabledSignInMethods = `["otp"]` }},
		{"allowRememberedBrowser", func(c *record.Client) { c.AllowRememberedBrowser = false }},
		{"isPublic", func(c *record.Client) { c.IsPublic = true }},
		{"authorizationCodeEnabled", func(c *record.Client) { c.AuthorizationCodeEnabled = false }},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			database := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)

			locked := *base
			tc.mutate(&locked)

			// Request omits defaultAcrLevel so authorizationCodeEnabled mismatch hits 409 rather than ACR 400.
			reqMap := map[string]any{
				"clientIdentifier":       base.ClientIdentifier,
				"description":            "Updated",
				"websiteUrl":             base.WebsiteURL,
				"privacyPolicyUrl":       base.PrivacyPolicyURL,
				"termsOfServiceUrl":      base.TermsOfServiceURL,
				"displayName":            base.DisplayName,
				"enabled":                base.Enabled,
				"consentRequired":        base.ConsentRequired,
				"showLogo":               base.ShowLogo,
				"showDisplayName":        base.ShowDisplayName,
				"showDescription":        base.ShowDescription,
				"showWebsiteUrl":         base.ShowWebsiteURL,
				"allowRememberedBrowser": base.AllowRememberedBrowser,
				"expectedSettings":       validClientExpectedMap(base),
			}
			bodyBytes, err := json.Marshal(reqMap)
			require.NoError(t, err)

			tx := &sql.Tx{}
			database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(base, nil).Once()
			datamocks.ExpectRunInTransaction(database, tx)
			expectAdministratorsLock(database, tx)
			database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
			database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(&locked, nil).Once()

			req := putClientRawRequest(string(bodyBytes), "authserver:manage")
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

			require.Equal(t, http.StatusConflict, rr.Code, "body=%s", rr.Body.String())
			code, desc, field := decodeClientErrorEnvelope(t, rr)
			assert.Equal(t, "CONCURRENT_UPDATE", code)
			assert.NotEmpty(t, desc)
			assert.Empty(t, field)
			assert.NotContains(t, rr.Body.String(), "portal-renamed")
			assert.NotContains(t, rr.Body.String(), "Other Portal")
			assertNotAttemptedOnClientDatabase(t, database, "SetClientIdentifier", "SetClientRememberConsent", "UpdateClient")
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestHandleClientUpdatePut_LegacyBaselineCannotOverwriteExclusions(t *testing.T) {
	base := sampleStoredClient()
	expected := validClientExpectedMap(base)
	delete(expected, "disabledSignInMethods")
	locked := *base
	locked.DisabledSignInMethods = `["otp"]`
	db := datamocks.NewDatabase(t)
	tx := new(sql.Tx)
	db.EXPECT().GetClientByID(mock.Anything, (*sql.Tx)(nil), base.ID).Return(base, nil).Once()
	datamocks.ExpectRunInTransaction(db, tx)
	expectAdministratorsLock(db, tx)
	db.EXPECT().AcquireClientRow(mock.Anything, tx, base.ID).Return(nil).Once()
	db.EXPECT().GetClientByID(mock.Anything, tx, base.ID).Return(&locked, nil).Once()

	req := putClientRawRequest(marshalClientPutBody(t, base, expected), "authserver:manage")
	rr := httptest.NewRecorder()
	HandleClientUpdatePut(db, inputvalidation.NewIdentifierValidator(), handlersmocks.NewAuditLogger(t)).ServeHTTP(rr, req)
	require.Equal(t, http.StatusConflict, rr.Code, rr.Body.String())
	code, _, _ := decodeClientErrorEnvelope(t, rr)
	assert.Equal(t, "CONCURRENT_UPDATE", code)
}

func TestHandleClientUpdatePut_PrecedenceUnderLock(t *testing.T) {
	t.Run("locked default ACR applicability 400 takes precedence over stale expectedSettings 409", func(t *testing.T) {
		base := sampleStoredClient()
		locked := *base
		locked.AuthorizationCodeEnabled = false
		locked.Description = "Changed concurrently too"

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(base, nil).Once()
		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(&locked, nil).Once()

		body := marshalClientPutBody(t, base, validClientExpectedMap(base))
		req := putClientRawRequest(body, "authserver:manage")
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusBadRequest, rr.Code, "body=%s", rr.Body.String())
		code, _, _ := decodeClientErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client.default_acr_not_applicable", code)
		assertNotAttemptedOnClientDatabase(t, database, "SetClientIdentifier", "UpdateClient")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})

	t.Run("locked target ceiling 403 takes precedence over default ACR 400 and stale expectedSettings 409", func(t *testing.T) {
		base := sampleStoredClient()
		locked := *base
		locked.AuthorizationCodeEnabled = false
		locked.AdministrativeScopesAllowed = true

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx := &sql.Tx{}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(base, nil).Once()
		// Pre-tx target ceiling check sees ordinary client.
		database.On("GetClientPermissionsByClientID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return([]record.ClientPermission{}, nil).Once()
		database.On("GetClientRolesByClientID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return([]record.ClientRole{}, nil).Once()
		database.On("GetClientGroupsByClientID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return([]record.ClientGroup{}, nil).Once()

		datamocks.ExpectRunInTransaction(database, tx)
		expectAdministratorsLock(database, tx)
		database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(&locked, nil).Once()
		auditLogger.On("Log", mock.Anything, audit.EventAdministratorChangeRefused, mock.Anything).Return().Once()

		body := marshalClientPutBody(t, base, validClientExpectedMap(base))
		req := putClientRawRequest(body, "authserver:manage-clients")
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusForbidden, rr.Code, "body=%s", rr.Body.String())
		code, _, _ := decodeClientErrorEnvelope(t, rr)
		assert.Equal(t, "MANAGE_SCOPE_REQUIRED", code)
		assertNotAttemptedOnClientDatabase(t, database, "SetClientIdentifier", "UpdateClient")
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything)
	})

	t.Run("retry compares same request against freshly locked row without leaking first attempt", func(t *testing.T) {
		base := sampleStoredClient()
		changed := *base
		changed.DisplayName = "Changed Before Retry"

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		tx1 := &sql.Tx{}
		tx2 := &sql.Tx{}
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(base, nil).Once()
		var retryErr error
		database.On("RunInTransaction", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
			fn := args.Get(1).(func(*sql.Tx) error)
			err1 := fn(tx1)
			require.Error(t, err1)
			retryErr = fn(tx2)
		}).Return(func(context.Context, func(*sql.Tx) error) error {
			return retryErr
		}).Once()

		// Attempt 1 matches, hits simulated error at UpdateClient.
		expectAdministratorsLock(database, tx1)
		database.On("AcquireClientRow", mock.Anything, tx1, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, tx1, int64(7)).Return(base, nil).Once()
		database.On("SetClientIdentifier", mock.Anything, tx1, int64(7), base.ClientIdentifier).Return(false, nil).Once()
		database.On("UpdateClient", mock.Anything, tx1, mock.Anything).Return(errs.New("deadlock")).Once()

		// Attempt 2 reloads freshly locked changed row and rejects with 409.
		expectAdministratorsLock(database, tx2)
		database.On("AcquireClientRow", mock.Anything, tx2, int64(7)).Return(nil).Once()
		database.On("GetClientByID", mock.Anything, tx2, int64(7)).Return(&changed, nil).Once()

		body := marshalClientPutBody(t, base, validClientExpectedMap(base))
		req := putClientRawRequest(body, "authserver:manage")
		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

		require.Equal(t, http.StatusConflict, rr.Code, "body=%s", rr.Body.String())
		code, _, _ := decodeClientErrorEnvelope(t, rr)
		assert.Equal(t, "CONCURRENT_UPDATE", code)
		auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
	})
}

func TestHandleClientUpdatePut_StaleRenameRevokesNothing(t *testing.T) {
	base := sampleStoredClient()
	locked := *base
	locked.Description = "Someone else edited description"

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	tx := &sql.Tx{}
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(base, nil).Once()
	datamocks.ExpectRunInTransaction(database, tx)
	expectAdministratorsLock(database, tx)
	database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(&locked, nil).Once()

	reqMap := map[string]any{
		"clientIdentifier":       "portal-renamed",
		"description":            base.Description,
		"websiteUrl":             base.WebsiteURL,
		"privacyPolicyUrl":       base.PrivacyPolicyURL,
		"termsOfServiceUrl":      base.TermsOfServiceURL,
		"displayName":            base.DisplayName,
		"enabled":                base.Enabled,
		"consentRequired":        base.ConsentRequired,
		"showLogo":               base.ShowLogo,
		"showDisplayName":        base.ShowDisplayName,
		"showDescription":        base.ShowDescription,
		"showWebsiteUrl":         base.ShowWebsiteURL,
		"defaultAcrLevel":        string(base.DefaultACRLevel),
		"allowRememberedBrowser": base.AllowRememberedBrowser,
		"expectedSettings":       validClientExpectedMap(base),
	}
	bodyBytes, err := json.Marshal(reqMap)
	require.NoError(t, err)

	req := putClientRawRequest(string(bodyBytes), "authserver:manage")
	rr := httptest.NewRecorder()
	HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

	require.Equal(t, http.StatusConflict, rr.Code, "body=%s", rr.Body.String())
	code, _, _ := decodeClientErrorEnvelope(t, rr)
	assert.Equal(t, "CONCURRENT_UPDATE", code)
	assertNotAttemptedOnClientDatabase(t, database, "SetClientIdentifier", "RevokeCodesByClientID", "UpdateClient")
	auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
}

func TestHandleClientUpdatePut_EmptyAndFalseExpectedValuesAccepted(t *testing.T) {
	stored := &record.Client{
		ID:                       7,
		ClientIdentifier:         "minimal-app",
		Description:              "",
		WebsiteURL:               "",
		PrivacyPolicyURL:         "",
		TermsOfServiceURL:        "",
		DisplayName:              "",
		Enabled:                  false,
		ConsentRequired:          false,
		RememberConsent:          false,
		ShowLogo:                 false,
		ShowDisplayName:          false,
		ShowDescription:          false,
		ShowWebsiteURL:           false,
		DefaultACRLevel:          record.ACRLevel1,
		AllowRememberedBrowser:   false,
		IsPublic:                 true,
		AuthorizationCodeEnabled: false,
	}

	database := datamocks.NewDatabase(t)
	auditLogger := handlersmocks.NewAuditLogger(t)
	tx := &sql.Tx{}
	database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
	datamocks.ExpectRunInTransaction(database, tx)
	expectAdministratorsLock(database, tx)
	database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
	database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(stored, nil).Once()
	database.On("SetClientIdentifier", mock.Anything, tx, int64(7), "minimal-app").Return(false, nil).Once()
	database.On("UpdateClient", mock.Anything, tx, mock.Anything).Return(nil).Once()
	auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()
	database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()

	reqMap := map[string]any{
		"clientIdentifier":       "minimal-app",
		"description":            "Now described",
		"displayName":            "",
		"websiteUrl":             "",
		"privacyPolicyUrl":       "",
		"termsOfServiceUrl":      "",
		"showLogo":               false,
		"showDisplayName":        false,
		"showDescription":        false,
		"showWebsiteUrl":         false,
		"enabled":                true,
		"consentRequired":        false,
		"defaultAcrLevel":        "",
		"allowRememberedBrowser": false,
		"expectedSettings":       validClientExpectedMap(stored),
	}
	bodyBytes, err := json.Marshal(reqMap)
	require.NoError(t, err)

	req := putClientRawRequest(string(bodyBytes), "authserver:manage")
	rr := httptest.NewRecorder()
	HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code, "body=%s", rr.Body.String())
}

func TestHandleClientUpdatePut_MultilineDisplayNamePreservationAndEdits(t *testing.T) {
	hundredLF := strings.Repeat("a", 98) + "\nb"
	hundredOneCRLF := strings.Repeat("a", 98) + "\r\nb"
	require.Equal(t, 100, inputvalidation.TextLength(hundredLF))
	require.Equal(t, 101, inputvalidation.TextLength(hundredOneCRLF))

	t.Run("unchanged display name matching expectedSettings is preserved verbatim including outer whitespace and mixed endings", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			stored string
		}{
			{"mixed endings with outer blank lines and spaces", "\n  Acme\r\nPortal\rApp  \n"},
			{"100 UTF-16 unit LF value", hundredLF},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stored := sampleStoredClient()
				stored.DisplayName = tc.stored

				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := &sql.Tx{}
				var written *record.Client
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
				datamocks.ExpectRunInTransaction(database, tx)
				expectAdministratorsLock(database, tx)
				database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(stored, nil).Once()
				database.On("SetClientIdentifier", mock.Anything, tx, int64(7), stored.ClientIdentifier).Return(false, nil).Once()
				database.On("UpdateClient", mock.Anything, tx, mock.Anything).Run(func(args mock.Arguments) {
					c := args.Get(2).(*record.Client)
					cp := *c
					written = &cp
				}).Return(nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()
				database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
				database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
				database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
				database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()

				reqMap := map[string]any{
					"clientIdentifier":       stored.ClientIdentifier,
					"description":            "Edited description",
					"websiteUrl":             stored.WebsiteURL,
					"privacyPolicyUrl":       stored.PrivacyPolicyURL,
					"termsOfServiceUrl":      stored.TermsOfServiceURL,
					"displayName":            tc.stored,
					"enabled":                stored.Enabled,
					"consentRequired":        stored.ConsentRequired,
					"showLogo":               stored.ShowLogo,
					"showDisplayName":        stored.ShowDisplayName,
					"showDescription":        stored.ShowDescription,
					"showWebsiteUrl":         stored.ShowWebsiteURL,
					"defaultAcrLevel":        string(stored.DefaultACRLevel),
					"allowRememberedBrowser": stored.AllowRememberedBrowser,
					"expectedSettings":       validClientExpectedMap(stored),
				}
				bodyBytes, err := json.Marshal(reqMap)
				require.NoError(t, err)

				rr := httptest.NewRecorder()
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putClientRawRequest(string(bodyBytes), "authserver:manage"))

				require.Equal(t, http.StatusOK, rr.Code, "body=%s", rr.Body.String())
				require.NotNil(t, written)
				assert.Equal(t, tc.stored, written.DisplayName)
				assert.Equal(t, "Edited description", written.Description)
			})
		}
	})

	t.Run("genuine display name edits trim outer whitespace and accept joins, clears, and 100-unit LF", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			stored    string
			submitted string
			want      string
		}{
			{"multiline edit trims outer whitespace", "Acme\r\nPortal", "  First\nSecond  ", "First\nSecond"},
			{"explicit join", "Acme\r\nPortal", "Acme Portal", "Acme Portal"},
			{"explicit clear", "Acme\r\nPortal", "", ""},
			{"100-unit LF edit", "Acme\r\nPortal", hundredLF, hundredLF},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stored := sampleStoredClient()
				stored.DisplayName = tc.stored

				database := datamocks.NewDatabase(t)
				auditLogger := handlersmocks.NewAuditLogger(t)
				tx := &sql.Tx{}
				var written *record.Client
				database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()
				datamocks.ExpectRunInTransaction(database, tx)
				expectAdministratorsLock(database, tx)
				database.On("AcquireClientRow", mock.Anything, tx, int64(7)).Return(nil).Once()
				database.On("GetClientByID", mock.Anything, tx, int64(7)).Return(stored, nil).Once()
				database.On("SetClientIdentifier", mock.Anything, tx, int64(7), stored.ClientIdentifier).Return(false, nil).Once()
				database.On("UpdateClient", mock.Anything, tx, mock.Anything).Run(func(args mock.Arguments) {
					c := args.Get(2).(*record.Client)
					cp := *c
					written = &cp
				}).Return(nil).Once()
				auditLogger.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()
				database.On("ClientLoadRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
				database.On("ClientLoadPostLogoutRedirectURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
				database.On("ClientLoadAccountReturnURIs", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
				database.On("ClientLoadWebOrigins", mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()

				reqMap := map[string]any{
					"clientIdentifier":       stored.ClientIdentifier,
					"description":            stored.Description,
					"websiteUrl":             stored.WebsiteURL,
					"privacyPolicyUrl":       stored.PrivacyPolicyURL,
					"termsOfServiceUrl":      stored.TermsOfServiceURL,
					"displayName":            tc.submitted,
					"enabled":                stored.Enabled,
					"consentRequired":        stored.ConsentRequired,
					"showLogo":               stored.ShowLogo,
					"showDisplayName":        stored.ShowDisplayName,
					"showDescription":        stored.ShowDescription,
					"showWebsiteUrl":         stored.ShowWebsiteURL,
					"defaultAcrLevel":        string(stored.DefaultACRLevel),
					"allowRememberedBrowser": stored.AllowRememberedBrowser,
					"expectedSettings":       validClientExpectedMap(stored),
				}
				bodyBytes, err := json.Marshal(reqMap)
				require.NoError(t, err)

				rr := httptest.NewRecorder()
				HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putClientRawRequest(string(bodyBytes), "authserver:manage"))

				require.Equal(t, http.StatusOK, rr.Code, "body=%s", rr.Body.String())
				require.NotNil(t, written)
				assert.Equal(t, tc.want, written.DisplayName)
			})
		}
	})

	t.Run("over-limit multiline display name is refused without writing", func(t *testing.T) {
		stored := sampleStoredClient()
		stored.DisplayName = "Acme\r\nPortal"

		database := datamocks.NewDatabase(t)
		auditLogger := handlersmocks.NewAuditLogger(t)
		database.On("GetClientByID", mock.Anything, (*sql.Tx)(nil), int64(7)).Return(stored, nil).Once()

		reqMap := map[string]any{
			"clientIdentifier":       stored.ClientIdentifier,
			"description":            stored.Description,
			"displayName":            hundredOneCRLF,
			"websiteUrl":             stored.WebsiteURL,
			"privacyPolicyUrl":       stored.PrivacyPolicyURL,
			"termsOfServiceUrl":      stored.TermsOfServiceURL,
			"showLogo":               stored.ShowLogo,
			"showDisplayName":        stored.ShowDisplayName,
			"showDescription":        stored.ShowDescription,
			"showWebsiteUrl":         stored.ShowWebsiteURL,
			"enabled":                stored.Enabled,
			"consentRequired":        stored.ConsentRequired,
			"defaultAcrLevel":        string(stored.DefaultACRLevel),
			"allowRememberedBrowser": stored.AllowRememberedBrowser,
			"expectedSettings":       validClientExpectedMap(stored),
		}
		bodyBytes, err := json.Marshal(reqMap)
		require.NoError(t, err)

		rr := httptest.NewRecorder()
		HandleClientUpdatePut(database, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, putClientRawRequest(string(bodyBytes), "authserver:manage"))

		require.Equal(t, http.StatusBadRequest, rr.Code, "body=%s", rr.Body.String())
		code, _, _ := decodeClientErrorEnvelope(t, rr)
		assert.Equal(t, "handler.client.display_name_too_long", code)
		assertNotAttemptedOnClientDatabase(t, database, "UpdateClient")
	})
}

// Keep unused context import check clean when extending tests.
var _ = context.Background

func TestClientMethodsRefusals(t *testing.T) {
	for _, tc := range []struct {
		method string
		level  string
	}{{"pwd", "1"}, {"otp", "2"}} {
		t.Run(tc.method, func(t *testing.T) {
			base := sampleStoredClient()
			db := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			tx := &sql.Tx{}
			db.EXPECT().GetClientByID(mock.Anything, (*sql.Tx)(nil), base.ID).Return(base, nil).Once()
			datamocks.ExpectRunInTransaction(db, tx)
			expectAdministratorsLock(db, tx)
			db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(storedSignInMethodsSettings(), nil).Once()
			db.EXPECT().AcquireClientRow(mock.Anything, tx, base.ID).Return(nil).Once()
			db.EXPECT().GetClientByID(mock.Anything, tx, base.ID).Return(base, nil).Once()
			body := withExpectedClientSettingsJSON(`{"clientIdentifier":"portal-app","enabled":true,"disabledSignInMethods":["`+tc.method+`"]}`, base)
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(db, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, inRequestLanguage(putClientRawRequest(body, "authserver:manage"), "en"))
			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, description, field := decodeClientErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client.methods_blocked", code)
			assert.Equal(t, "/disabledSignInMethods", field)
			assert.Contains(t, description, "portal-app")
			assert.Contains(t, description, "level "+tc.level)
		})
	}

	for _, tc := range []struct {
		name    string
		methods string
	}{
		{"unknown method", `["unknown"]`},
		{"duplicate method", `["pwd","pwd"]`},
		{"fallback recovery_code", `["recovery_code"]`},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			base := sampleStoredClient()
			db := datamocks.NewDatabase(t)
			auditLogger := handlersmocks.NewAuditLogger(t)
			db.EXPECT().GetClientByID(mock.Anything, (*sql.Tx)(nil), base.ID).Return(base, nil).Once()

			body := withExpectedClientSettingsJSON(`{"clientIdentifier":"portal-app","enabled":true,"disabledSignInMethods":`+tc.methods+`}`, base)
			rr := httptest.NewRecorder()
			HandleClientUpdatePut(db, inputvalidation.NewIdentifierValidator(), auditLogger).ServeHTTP(rr, inRequestLanguage(putClientRawRequest(body, "authserver:manage"), "en"))

			require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
			code, _, field := decodeClientErrorEnvelope(t, rr)
			assert.Equal(t, "handler.client.invalid_methods", code)
			assert.Equal(t, "/disabledSignInMethods", field)
			db.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			auditLogger.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})
	}
}

func TestClientMethodsSaveExcludesOneOfTwoPrimaryMethods(t *testing.T) {
	registry := testSignInMethodsSyntheticRegistry(t, nil, nil)
	base := sampleStoredClient()
	deployment := storedSignInMethodsSettings()
	deployment.SignInMethodsLevel1 = `["pwd","passkey"]`
	db := datamocks.NewDatabase(t)
	log := handlersmocks.NewAuditLogger(t)
	tx := &sql.Tx{}
	db.EXPECT().GetClientByID(mock.Anything, (*sql.Tx)(nil), base.ID).Return(base, nil).Once()
	datamocks.ExpectRunInTransaction(db, tx)
	expectAdministratorsLock(db, tx)
	db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(deployment, nil).Once()
	db.EXPECT().AcquireClientRow(mock.Anything, tx, base.ID).Return(nil).Once()
	db.EXPECT().GetClientByID(mock.Anything, tx, base.ID).Return(base, nil).Once()
	db.EXPECT().SetClientIdentifier(mock.Anything, tx, base.ID, base.ClientIdentifier).Return(false, nil).Once()
	db.EXPECT().UpdateClient(mock.Anything, tx, mock.MatchedBy(func(c *record.Client) bool { return c.DisabledSignInMethods == `["pwd"]` })).Return(nil).Once()
	log.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()
	db.EXPECT().ClientLoadRedirectURIs(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	db.EXPECT().ClientLoadPostLogoutRedirectURIs(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	db.EXPECT().ClientLoadAccountReturnURIs(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	db.EXPECT().ClientLoadWebOrigins(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
	body := withExpectedClientSettingsJSON(`{"clientIdentifier":"portal-app","enabled":true,"disabledSignInMethods":["pwd"]}`, base)
	rr := httptest.NewRecorder()
	handleClientUpdatePutWithRegistry(db, inputvalidation.NewIdentifierValidator(), log, registry).ServeHTTP(rr, putClientRawRequest(body, "authserver:manage"))
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Contains(t, rr.Body.String(), `"disabledSignInMethods":["pwd"]`)

	t.Run("selective admin verification due challenges only when disabledSignInMethods changes", func(t *testing.T) {
		selectiveSettings := &record.Settings{
			ID:                  1,
			AdminVerification:   record.AdminSelective,
			SignInMethodsLevel1: `["pwd","passkey"]`,
			SignInMethodsLevel2: `["otp"]`,
		}
		withSelectiveDue := func(r *http.Request) *http.Request {
			token, ok := reqctx.ValidatedTokenFrom(r.Context())
			require.True(t, ok)
			ctx := reqctx.WithBearerToken(r.Context(), token)
			ctx = reqctx.WithSettings(ctx, selectiveSettings)
			ctx = reqctx.WithActingUserID(ctx, 42)
			return r.WithContext(ctx)
		}

		t.Run("changed disabledSignInMethods challenges without opening a transaction", func(t *testing.T) {
			caseDB := datamocks.NewDatabase(t)
			caseLog := handlersmocks.NewAuditLogger(t)
			caseDB.EXPECT().GetClientByID(mock.Anything, (*sql.Tx)(nil), base.ID).Return(base, nil).Once()

			reqBody := withExpectedClientSettingsJSON(`{"clientIdentifier":"portal-app","description":"Updated","enabled":true,"allowRememberedBrowser":true,"disabledSignInMethods":["pwd"]}`, base)
			req := withSelectiveDue(putClientRawRequest(reqBody, "authserver:manage"))
			rec := httptest.NewRecorder()
			handleClientUpdatePutWithRegistry(caseDB, inputvalidation.NewIdentifierValidator(), caseLog, registry).ServeHTTP(rec, req)

			require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
			code, _, _ := decodeClientErrorEnvelope(t, rec)
			assert.Equal(t, "INSUFFICIENT_USER_AUTHENTICATION", code)
			caseDB.AssertNotCalled(t, "RunInTransaction", mock.Anything, mock.Anything)
			caseLog.AssertNotCalled(t, "Log", mock.Anything, mock.Anything, mock.Anything)
		})

		t.Run("unchanged disabledSignInMethods saves without step-up", func(t *testing.T) {
			caseDB := datamocks.NewDatabase(t)
			caseLog := handlersmocks.NewAuditLogger(t)
			caseTx := &sql.Tx{}
			caseDB.EXPECT().GetClientByID(mock.Anything, (*sql.Tx)(nil), base.ID).Return(base, nil).Once()
			datamocks.ExpectRunInTransaction(caseDB, caseTx)
			expectAdministratorsLock(caseDB, caseTx)
			caseDB.EXPECT().AcquireClientRow(mock.Anything, caseTx, base.ID).Return(nil).Once()
			caseDB.EXPECT().GetClientByID(mock.Anything, caseTx, base.ID).Return(base, nil).Once()
			caseDB.EXPECT().SetClientIdentifier(mock.Anything, caseTx, base.ID, base.ClientIdentifier).Return(false, nil).Once()
			caseDB.EXPECT().UpdateClient(mock.Anything, caseTx, mock.Anything).Return(nil).Once()
			caseLog.On("Log", mock.Anything, audit.EventUpdatedClientSettings, mock.Anything).Return().Once()
			caseDB.EXPECT().ClientLoadRedirectURIs(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
			caseDB.EXPECT().ClientLoadPostLogoutRedirectURIs(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
			caseDB.EXPECT().ClientLoadAccountReturnURIs(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()
			caseDB.EXPECT().ClientLoadWebOrigins(mock.Anything, (*sql.Tx)(nil), mock.Anything).Return(nil).Once()

			reqBody := withExpectedClientSettingsJSON(`{"clientIdentifier":"portal-app","description":"Presentation edit","websiteUrl":"https://portal.example","privacyPolicyUrl":"https://portal.example/privacy","termsOfServiceUrl":"https://portal.example/terms","displayName":"Portal","enabled":true,"consentRequired":false,"showLogo":true,"showDisplayName":true,"showDescription":false,"showWebsiteUrl":true,"defaultAcrLevel":"urn:goiabada:level2_optional","allowRememberedBrowser":true,"disabledSignInMethods":[]}`, base)
			req := withSelectiveDue(putClientRawRequest(reqBody, "authserver:manage"))
			rec := httptest.NewRecorder()
			handleClientUpdatePutWithRegistry(caseDB, inputvalidation.NewIdentifierValidator(), caseLog, registry).ServeHTTP(rec, req)

			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		})
	})
}

func TestClientMethodsRefuseAdministratorLockout(t *testing.T) {
	base := testAdminConsoleClient(record.ACRLevel1)
	base.ID = 7
	deployment := storedSignInMethodsSettings()
	deployment.SignInMethodsLevel1 = `["pwd","passkey"]`
	admin := &record.User{ID: 42, Subject: grantCaller, Enabled: true, PasswordHash: "hash"}
	db := datamocks.NewDatabase(t)
	tx := &sql.Tx{}
	db.EXPECT().GetClientByID(mock.Anything, (*sql.Tx)(nil), base.ID).Return(base, nil).Once()
	datamocks.ExpectRunInTransaction(db, tx)
	expectAdministratorsLock(db, tx)
	db.EXPECT().GetUserByIDForUpdate(mock.Anything, tx, admin.ID).Return(admin, nil).Once()
	db.EXPECT().GetSettingsByIDForShare(mock.Anything, tx, int64(1)).Return(deployment, nil).Once()
	db.EXPECT().AcquireClientRow(mock.Anything, tx, base.ID).Return(nil).Once()
	db.EXPECT().GetClientByID(mock.Anything, tx, base.ID).Return(base, nil).Once()
	body := withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","enabled":true,"disabledSignInMethods":["pwd"]}`, base)
	request := putClientRawRequest(body, "authserver:manage")
	request = request.WithContext(reqctx.WithActingUserID(request.Context(), admin.ID))
	rr := httptest.NewRecorder()
	handleClientUpdatePutWithRegistry(db, inputvalidation.NewIdentifierValidator(), handlersmocks.NewAuditLogger(t), testSignInMethodsSyntheticRegistry(t, nil, nil)).ServeHTTP(rr, request)
	require.Equal(t, http.StatusBadRequest, rr.Code, rr.Body.String())
	_, _, field := decodeClientErrorEnvelope(t, rr)
	assert.Equal(t, "/disabledSignInMethods", field)

	t.Run("changing only defaultAcrLevel on admin-console-client points refusal at /defaultAcrLevel", func(t *testing.T) {
		consoleBase := testAdminConsoleClient(record.ACRLevel1)
		consoleBase.ID = 7
		entryDeployment := storedSignInMethodsSettings()
		entryDeployment.AdminVerification = record.AdminVerifyAtEntry
		entryDeployment.SignInMethodsLevel1 = `["pwd"]`
		entryDeployment.SignInMethodsLevel2 = `["webauthn"]`
		otpAdmin := &record.User{ID: 42, Subject: grantCaller, Enabled: true, PasswordHash: "hash", OTPEnabled: true}

		caseDB := datamocks.NewDatabase(t)
		caseTx := &sql.Tx{}
		caseDB.EXPECT().GetClientByID(mock.Anything, (*sql.Tx)(nil), consoleBase.ID).Return(consoleBase, nil).Once()
		datamocks.ExpectRunInTransaction(caseDB, caseTx)
		expectAdministratorsLock(caseDB, caseTx)
		caseDB.EXPECT().GetUserByIDForUpdate(mock.Anything, caseTx, otpAdmin.ID).Return(otpAdmin, nil).Once()
		caseDB.EXPECT().GetSettingsByIDForShare(mock.Anything, caseTx, int64(1)).Return(entryDeployment, nil).Once()
		caseDB.EXPECT().AcquireClientRow(mock.Anything, caseTx, consoleBase.ID).Return(nil).Once()
		caseDB.EXPECT().GetClientByID(mock.Anything, caseTx, consoleBase.ID).Return(consoleBase, nil).Once()

		reqBody := withExpectedClientSettingsJSON(`{"clientIdentifier":"admin-console-client","enabled":true,"defaultAcrLevel":"urn:goiabada:level2_mandatory"}`, consoleBase)
		req := putClientRawRequest(reqBody, "authserver:manage")
		req = req.WithContext(reqctx.WithActingUserID(req.Context(), otpAdmin.ID))
		rec := httptest.NewRecorder()
		handleClientUpdatePutWithRegistry(caseDB, inputvalidation.NewIdentifierValidator(), handlersmocks.NewAuditLogger(t), testSignInMethodsSyntheticRegistry(t, nil, nil)).ServeHTTP(rec, req)

		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		_, _, gotField := decodeClientErrorEnvelope(t, rec)
		assert.Equal(t, "/defaultAcrLevel", gotField)
	})
}
