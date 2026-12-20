package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient/oauthclienttest"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/builtin"
)

const adminStepUpScope = "openid email profile authserver:manage"

func writeStepUpChallenge(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	writeTestJSON(w, api.ErrorResponse{
		ErrorCode:        "INSUFFICIENT_USER_AUTHENTICATION",
		ErrorDescription: "This endpoint requires a more recent sign-in, or a stronger one.",
	})
}

func multipartUploadBody(t *testing.T, fieldName, filename string) (string, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	part, err := writer.CreateFormFile(fieldName, filename)
	require.NoError(t, err)
	_, err = part.Write([]byte("sample-upload-bytes"))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return writer.FormDataContentType(), &buf
}

func serveConsoleRequest(
	t *testing.T,
	s *Server,
	method, path string,
	cookies []*http.Cookie,
	contentType string,
	body *bytes.Buffer,
	extraHeaders map[string]string,
) *httptest.ResponseRecorder {
	t.Helper()
	var req *http.Request
	if body != nil {
		req = httptest.NewRequest(method, path, bytes.NewReader(body.Bytes()))
	} else {
		req = httptest.NewRequest(method, path, nil)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Origin", "https://console.example.test")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

func writeTestJSON(w http.ResponseWriter, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	_, _ = w.Write(data)
}

func assertStepUpAuthorizeURL(t *testing.T, s *Server, authURL string) {
	t.Helper()
	prefix := s.cfg.AuthServer.BaseURL + "/auth/authorize?"
	require.True(t, strings.HasPrefix(authURL, prefix), "expected authorize URL prefix %q, got %q", prefix, authURL)
	q, err := url.ParseQuery(strings.TrimPrefix(authURL, prefix))
	require.NoError(t, err)
	assert.Equal(t, builtin.AdminConsoleClientIdentifier, q.Get("client_id"))
	assert.Equal(t, "login", q.Get("prompt"))
	assert.Equal(t, render.StepUpACRValues, q.Get("acr_values"))
	assert.Empty(t, q.Get("max_age"))
	assert.Equal(t, "form_post", q.Get("response_mode"))
	assert.Equal(t, "S256", q.Get("code_challenge_method"))
}

func assertSealedStepUpHandshake(t *testing.T, s *Server, rec *httptest.ResponseRecorder, wantReturnPath string) {
	t.Helper()
	var handshakeCookie *http.Cookie
	wantCookieName := s.sessionStore.CookieName(oauthclient.SignInHandshakeCookie)
	for _, c := range rec.Result().Cookies() {
		if c.Name == wantCookieName {
			handshakeCookie = c
			break
		}
	}
	require.NotNil(t, handshakeCookie, "expected sealed handshake cookie %q", wantCookieName)
	values, err := s.sessionStore.OpenCookieValues(oauthclient.SignInHandshakeCookie, handshakeCookie.Value)
	require.NoError(t, err)
	wantSubject := oauthclienttest.ValidClaims()["sub"].(string)
	assert.Equal(t, wantSubject, values[sessionkeys.ExpectedSubject])
	assert.Equal(t, "https://console.example.test"+wantReturnPath+"?signed_in_again=1", values[sessionkeys.RedirectBack])
}

func assertStepUpRedirectResponse(t *testing.T, s *Server, rec *httptest.ResponseRecorder, wantReturnPath string) {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Empty(t, rec.Header().Get("Location"))
	assert.Contains(t, rec.Body.String(), `href="`+wantReturnPath+`">Cancel`)
	assertStepUpAuthorizeURL(t, s, stepUpContinueURL(t, rec))
	assertSealedStepUpHandshake(t, s, rec, wantReturnPath)
}

func stepUpContinueURL(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code)
	match := regexp.MustCompile(`id="verify-continue" href="([^"]+)"`).FindStringSubmatch(rec.Body.String())
	require.Len(t, match, 2)
	return html.UnescapeString(match[1])
}

func assertStepUpJSONResponse(t *testing.T, s *Server, rec *httptest.ResponseRecorder, wantReturnPath string) {
	t.Helper()
	require.Equal(t, http.StatusForbidden, rec.Code, "expected 403 JSON step-up, body=%s", rec.Body.String())
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	var payload struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		RedirectURL      string `json:"redirectUrl"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &payload), "body=%s", rec.Body.String())
	assert.Equal(t, render.StepUpScriptErrorCode, payload.Error)
	assert.NotEmpty(t, payload.ErrorDescription)
	assertStepUpAuthorizeURL(t, s, payload.RedirectURL)
	assertSealedStepUpHandshake(t, s, rec, wantReturnPath)
}

// defaultAdminReadFixture answers ordinary Admin API GET reads so every protected admin handler
// reaches its protected Admin API call cleanly.
func defaultAdminReadFixture(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	switch r.URL.Path {
	case "/api/v1/admin/clients/7":
		writeTestJSON(w, api.GetClientResponse{
			Client: api.ClientResponse{
				ID:                       7,
				ClientIdentifier:         "app-client",
				Enabled:                  true,
				IsPublic:                 false,
				AuthorizationCodeEnabled: true,
				TokenExpirationInSeconds: 300,
			},
			CallerCan: api.ClientCallerCanResponse{
				Change:                       true,
				ReadOrReplaceSecret:          true,
				SwitchAdministrativeScopes:   true,
				SwitchTrustedFirstParty:      true,
				SetBackchannelLogoutURI:      true,
				AddAuthServerToIntrospection: true,
			},
		})
		return true
	case "/api/v1/admin/clients/7/permissions":
		writeTestJSON(w, api.GetClientPermissionsResponse{
			Client:      api.ClientResponse{ID: 7, ClientIdentifier: "app-client"},
			Permissions: []api.PermissionResponse{{ID: 11, PermissionIdentifier: "read"}},
		})
		return true
	case "/api/v1/admin/clients/7/sessions":
		writeTestJSON(w, api.GetClientSessionsResponse{
			Sessions: []api.UserSessionDetailResponse{{ID: 44, UserID: 9, IsCurrent: false}},
		})
		return true
	case "/api/v1/admin/resources/3":
		writeTestJSON(w, api.GetResourceResponse{
			Resource: api.ResourceResponse{ID: 3, ResourceIdentifier: "orders"},
		})
		return true
	case "/api/v1/admin/resources/3/permissions":
		writeTestJSON(w, api.GetPermissionsByResourceResponse{
			Permissions: []api.ResourcePermissionResponse{
				{ID: 11, PermissionIdentifier: "read", ResourceID: 3},
				{ID: 12, PermissionIdentifier: "write", ResourceID: 3},
			},
		})
		return true
	case "/api/v1/admin/groups/4":
		writeTestJSON(w, api.GetGroupResponse{
			Group: api.GroupResponse{ID: 4, GroupIdentifier: "ops"},
			CallerCan: api.GroupCallerCanResponse{
				Change:         true,
				ChangeHoldings: true,
				Delete:         true,
			},
		})
		return true
	case "/api/v1/admin/groups/4/permissions":
		writeTestJSON(w, api.GetGroupPermissionsResponse{
			Group:       api.GroupResponse{ID: 4, GroupIdentifier: "ops"},
			Permissions: []api.PermissionResponse{{ID: 11, PermissionIdentifier: "read"}},
		})
		return true
	case "/api/v1/admin/group-attributes/15":
		writeTestJSON(w, api.GetGroupAttributeResponse{
			Attribute: api.GroupAttributeResponse{ID: 15, GroupID: 4, Key: "dept", Value: "eng"},
		})
		return true
	case "/api/v1/admin/roles/5":
		writeTestJSON(w, api.GetRoleResponse{
			Role: api.RoleResponse{
				ID:                   5,
				RoleIdentifier:       "auditor",
				Description:          "Audit role",
				IncludeInAccessToken: true,
				IncludeInIDToken:     false,
				VisibleToAllClients:  true,
			},
			CallerCan: api.RoleCallerCanResponse{Change: true},
		})
		return true
	case "/api/v1/admin/legal-documents/6":
		writeTestJSON(w, api.LegalDocumentDetailResponse{
			LegalDocument: api.LegalDocumentResponse{
				ID:        6,
				Kind:      "must_accept",
				ShortName: "terms",
				Title:     "Terms",
			},
		})
		return true
	case "/api/v1/admin/users/9":
		writeTestJSON(w, api.GetUserResponse{
			User: api.UserResponse{
				ID:         9,
				Email:      "user@example.test",
				OTPEnabled: true,
			},
			CallerCan: api.UserCallerCanResponse{Change: true},
		})
		return true
	case "/api/v1/admin/users/9/permissions":
		writeTestJSON(w, api.GetUserPermissionsResponse{
			User:        api.UserResponse{ID: 9, Email: "user@example.test"},
			Permissions: []api.PermissionResponse{{ID: 11, PermissionIdentifier: "read"}},
		})
		return true
	case "/api/v1/admin/users/9/sessions":
		writeTestJSON(w, api.GetUserSessionsResponse{
			Sessions: []api.UserSessionDetailResponse{{ID: 55, UserID: 9, IsCurrent: false}},
		})
		return true
	case "/api/v1/admin/users/9/attributes":
		writeTestJSON(w, api.GetUserAttributesResponse{
			Attributes: []api.UserAttributeResponse{{ID: 19, UserID: 9, Key: "tier", Value: "gold"}},
		})
		return true
	case "/api/v1/admin/user-attributes/19":
		writeTestJSON(w, api.GetUserAttributeResponse{
			Attribute: api.UserAttributeResponse{ID: 19, UserID: 9, Key: "tier", Value: "gold"},
		})
		return true
	case "/api/v1/admin/settings/general":
		writeTestJSON(w, api.SettingsGeneralResponse{
			AppName: "Goiabada",
			Issuer:  "https://auth.example.test",
		})
		return true
	case "/api/v1/admin/settings/sign-in-methods":
		writeTestJSON(w, api.SettingsSignInMethodsResponse{
			Level1: []string{"pwd"},
			Level2: []string{"otp"},
			Methods: []api.SignInMethodResponse{
				{ID: "pwd", Kinds: []string{"knowledge"}, AllowedLevels: []int{1}, RequiresEnrollment: true, Needs: []string{}, MissingNeeds: []string{}, Available: true},
				{ID: "otp", Kinds: []string{"possession"}, AllowedLevels: []int{2}, RequiresEnrollment: true, Needs: []string{}, MissingNeeds: []string{}, Available: true},
				{ID: "pin_l2", Kinds: []string{"knowledge"}, AllowedLevels: []int{2}, RequiresEnrollment: true, Needs: []string{}, MissingNeeds: []string{}, Available: true},
			},
			Hints:       []api.SignInMethodAdviceResponse{{Code: "restricted_level1", Level: 1, Kinds: []string{}}},
			Warnings:    []api.SignInMethodAdviceResponse{},
			Diagnostics: []api.SignInMethodDiagnosticResponse{},
		})
		return true
	case "/api/v1/admin/settings/remember-browser":
		writeTestJSON(w, api.SettingsRememberBrowserResponse{
			Enabled:      true,
			LifetimeDays: 30,
		})
		return true
	case "/api/v1/admin/brand-themes":
		writeTestJSON(w, api.GetBrandThemesResponse{
			BrandThemes: []api.BrandThemeResponse{{Key: "blueberry"}},
		})
		return true
	case "/api/v1/admin/brands/8":
		writeTestJSON(w, api.GetBrandResponse{
			Brand: api.BrandResponse{
				ID:            8,
				Name:          "Acme",
				Appearance:    "auto",
				Theme:         "blueberry",
				Corners:       "rounded",
				Font:          "system-ui",
				BackgroundFit: "cover",
			},
			CallerCan: api.BrandCallerCanResponse{ChangeContent: true},
		})
		return true
	case "/api/v1/admin/email-templates/verification_code":
		writeTestJSON(w, api.GetEmailTemplateResponse{
			EmailTemplate: api.EmailTemplateResponse{
				ID:        "verification_code",
				HasButton: false,
				Languages: []api.EmailTemplateLanguageResponse{
					{
						Language:   "en",
						Status:     api.EmailTemplateStatusDefault,
						EditorText: api.EmailTemplateTextResponse{Subject: "Code", Body: "Body"},
					},
				},
			},
		})
		return true
	default:
		return false
	}
}

// Every protected Admin Console route (page reads, form posts, scripted JSON saves, uploads, exports,
// secret reads, and action-only routes) must recognize 401 INSUFFICIENT_USER_AUTHENTICATION before
// ordinary error classification and return the same verified subject to a canonical local GET page
// (#1171 decisions 5 and 6).
func TestAdminRoutes_ProtectedActionsHandleStepUpBeforeClassification(t *testing.T) {
	roleDescB64 := base64.RawURLEncoding.EncodeToString([]byte("Audit role"))

	type stepUpCase struct {
		name           string
		method         string
		path           string
		form           url.Values
		jsonBody       string
		uploadField    string
		wantJSON       bool
		wantReturnPath string
		wantAPIMethod  string
		wantAPIPath    string
	}

	expectedClientSettings, err := render.EncodeExpectedSettings(render.ExpectedClientSettingsForm{
		ExpectedClientSettings: api.ExpectedClientSettings{
			DisabledSignInMethods:    []string{},
			ClientIdentifier:         "app-client",
			Enabled:                  true,
			AuthorizationCodeEnabled: true,
		},
	})
	require.NoError(t, err)
	expectedGroupSettings, err := render.EncodeExpectedSettings(api.ExpectedGroupSettings{
		GroupIdentifier: "ops",
	})
	require.NoError(t, err)

	cases := []stepUpCase{
		// Clients
		{
			name: "client new POST", method: http.MethodPost, path: "/admin/clients/new",
			form:           url.Values{"clientIdentifier": {"new-app"}},
			wantReturnPath: "/admin/clients/new", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/clients",
		},
		{
			name: "client settings POST", method: http.MethodPost, path: "/admin/clients/7/settings",
			form:           url.Values{"clientIdentifier": {"app-client"}, "description": {""}, "displayName": {""}, "enabled": {"on"}, "expectedSettings": {expectedClientSettings}},
			wantReturnPath: "/admin/clients/7/settings", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7",
		},
		{
			name: "client tokens POST", method: http.MethodPost, path: "/admin/clients/7/tokens",
			form: url.Values{
				"tokenExpirationAmount":                {"5"},
				"tokenExpirationUnit":                  {"minutes"},
				"refreshTokenOfflineIdleTimeoutAmount": {"1"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"hours"},
				"refreshTokenOfflineMaxLifetimeAmount": {"2"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"hours"},
			},
			wantReturnPath: "/admin/clients/7/tokens", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/tokens",
		},
		{
			name: "client authentication explicit read", method: http.MethodPost, path: "/admin/clients/7/authentication/secret", wantJSON: true,
			wantReturnPath: "/admin/clients/7/authentication", wantAPIMethod: http.MethodGet, wantAPIPath: "/api/v1/admin/clients/7/secret",
		},
		{
			name: "client authentication POST", method: http.MethodPost, path: "/admin/clients/7/authentication",
			form:           url.Values{"publicConfidential": {"confidential"}, "clientSecret": {"super-secret-value"}},
			wantReturnPath: "/admin/clients/7/authentication", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/authentication",
		},
		{
			name: "client oauth2-flows POST", method: http.MethodPost, path: "/admin/clients/7/oauth2-flows",
			form:           url.Values{"authCodeEnabled": {"on"}},
			wantReturnPath: "/admin/clients/7/oauth2-flows", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/oauth2-flows",
		},
		{
			name: "client redirect-uris POST", method: http.MethodPost, path: "/admin/clients/7/redirect-uris",
			jsonBody: `{"clientId":7,"redirectURIs":["https://app.example/cb"],"expectedRedirectURIs":[]}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/redirect-uris", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/redirect-uris",
		},
		{
			name: "client sign-out-redirect-uris POST", method: http.MethodPost, path: "/admin/clients/7/sign-out-redirect-uris",
			jsonBody: `{"clientId":7,"signOutRedirectURIs":["https://app.example/out"],"expectedSignOutRedirectURIs":[]}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/sign-out-redirect-uris", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/post-logout-redirect-uris",
		},
		{
			name: "client account-return-uris POST", method: http.MethodPost, path: "/admin/clients/7/account-return-uris",
			jsonBody: `{"clientId":7,"accountReturnURIs":["https://app.example/settings"],"expectedAccountReturnURIs":[]}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/account-return-uris", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/account-return-uris",
		},
		{
			name: "client backchannel-logout POST", method: http.MethodPost, path: "/admin/clients/7/backchannel-logout",
			form:           url.Values{"backchannelLogoutUri": {"https://app.example/bcl"}},
			wantReturnPath: "/admin/clients/7/backchannel-logout", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/backchannel-logout",
		},
		{
			name: "client web-origins POST", method: http.MethodPost, path: "/admin/clients/7/web-origins",
			jsonBody: `{"clientId":7,"webOrigins":["https://app.example"],"expectedWebOrigins":[]}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/web-origins", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/web-origins",
		},
		{
			name: "client user-sessions delete POST", method: http.MethodPost, path: "/admin/clients/7/user-sessions/delete",
			jsonBody: `{"userSessionId":44}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/user-sessions", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/user-sessions/44",
		},
		{
			name: "client permissions POST", method: http.MethodPost, path: "/admin/clients/7/permissions",
			jsonBody: `{"clientId":7,"assignedPermissionsIds":[11],"expectedPermissionIds":[11]}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/permissions", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/permissions",
		},
		{
			name: "client roles POST", method: http.MethodPost, path: "/admin/clients/7/roles",
			jsonBody: `{"roleIds":[5],"expectedRoleIds":[]}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/roles", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/roles",
		},
		{
			name: "client groups POST", method: http.MethodPost, path: "/admin/clients/7/groups",
			jsonBody: `{"groupIds":[4],"expectedGroupIds":[]}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/groups", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/groups",
		},
		{
			name: "client introspection POST", method: http.MethodPost, path: "/admin/clients/7/introspection",
			jsonBody: `{"resourceIds":[3],"expectedResourceIds":[]}`,
			wantJSON: true, wantReturnPath: "/admin/clients/7/introspection", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/clients/7/introspection-resources",
		},
		{
			name: "client delete POST", method: http.MethodPost, path: "/admin/clients/7/delete",
			form:           url.Values{"clientIdentifier": {"app-client"}},
			wantReturnPath: "/admin/clients/7/delete", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/clients/7",
		},
		{
			name: "client logo upload POST", method: http.MethodPost, path: "/admin/clients/7/logo",
			uploadField: "picture",
			wantJSON:    true, wantReturnPath: "/admin/clients/7/logo", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/clients/7/logo",
		},
		{
			name: "client logo DELETE", method: http.MethodDelete, path: "/admin/clients/7/logo",
			wantJSON: true, wantReturnPath: "/admin/clients/7/logo", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/clients/7/logo",
		},

		// Resources
		{
			name: "resource new POST", method: http.MethodPost, path: "/admin/resources/new",
			form:           url.Values{"resourceIdentifier": {"billing"}},
			wantReturnPath: "/admin/resources/new", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/resources",
		},
		{
			name: "resource settings POST", method: http.MethodPost, path: "/admin/resources/3/settings",
			form: url.Values{
				"resourceIdentifier": {"orders"},
				"description":        {"Updated"},
				"expectedSettings":   {base64.RawURLEncoding.EncodeToString([]byte(`{"resourceIdentifier":"orders","description":""}`))},
			},
			wantReturnPath: "/admin/resources/3/settings", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/resources/3",
		},
		{
			name: "resource permissions POST", method: http.MethodPost, path: "/admin/resources/3/permissions",
			jsonBody: `{"resourceId":3,"permissions":[{"id":11,"identifier":"read","description":""}],"expectedPermissions":[]}`,
			wantJSON: true, wantReturnPath: "/admin/resources/3/permissions", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/resources/3/permissions",
		},
		{
			name: "resource users-with-permission remove POST", method: http.MethodPost, path: "/admin/resources/3/users-with-permission/remove/9/11",
			wantJSON: true, wantReturnPath: "/admin/resources/3/users-with-permission", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/permissions",
		},
		{
			name: "resource users-with-permission add POST", method: http.MethodPost, path: "/admin/resources/3/users-with-permission/add/9/12",
			wantJSON: true, wantReturnPath: "/admin/resources/3/users-with-permission/add/12", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/permissions",
		},
		{
			name: "resource groups-with-permission add POST", method: http.MethodPost, path: "/admin/resources/3/groups-with-permission/add/4/12",
			wantJSON: true, wantReturnPath: "/admin/resources/3/groups-with-permission", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/groups/4/permissions",
		},
		{
			name: "resource groups-with-permission remove POST", method: http.MethodPost, path: "/admin/resources/3/groups-with-permission/remove/4/11",
			wantJSON: true, wantReturnPath: "/admin/resources/3/groups-with-permission", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/groups/4/permissions",
		},
		{
			name: "resource delete POST", method: http.MethodPost, path: "/admin/resources/3/delete",
			form:           url.Values{"resourceIdentifier": {"orders"}},
			wantReturnPath: "/admin/resources/3/delete", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/resources/3",
		},

		// Groups
		{
			name: "group new POST", method: http.MethodPost, path: "/admin/groups/new",
			form:           url.Values{"groupIdentifier": {"team-a"}},
			wantReturnPath: "/admin/groups/new", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/groups",
		},
		{
			name: "group settings POST", method: http.MethodPost, path: "/admin/groups/4/settings",
			form:           url.Values{"groupIdentifier": {"ops"}, "description": {""}, "expectedSettings": {expectedGroupSettings}},
			wantReturnPath: "/admin/groups/4/settings", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/groups/4",
		},
		{
			name: "group delete POST", method: http.MethodPost, path: "/admin/groups/4/delete",
			form:           url.Values{"groupIdentifier": {"ops"}},
			wantReturnPath: "/admin/groups/4/delete", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/groups/4",
		},
		{
			name: "group attribute add POST", method: http.MethodPost, path: "/admin/groups/4/attributes/add",
			form:           url.Values{"attributeKey": {"dept"}, "attributeValue": {"eng"}},
			wantReturnPath: "/admin/groups/4/attributes/add", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/group-attributes",
		},
		{
			name: "group attribute edit POST", method: http.MethodPost, path: "/admin/groups/4/attributes/edit/15",
			form:           url.Values{"attributeKey": {"dept"}, "attributeValue": {"sec"}},
			wantReturnPath: "/admin/groups/4/attributes/edit/15", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/group-attributes/15",
		},
		{
			name: "group attribute remove POST", method: http.MethodPost, path: "/admin/groups/4/attributes/remove/15",
			jsonBody: `{}`,
			wantJSON: true, wantReturnPath: "/admin/groups/4/attributes", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/group-attributes/15",
		},
		{
			name: "group members add POST", method: http.MethodPost, path: "/admin/groups/4/members/add?userId=9",
			wantJSON: true, wantReturnPath: "/admin/groups/4/members/add", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/groups/4/members",
		},
		{
			name: "group members remove POST", method: http.MethodPost, path: "/admin/groups/4/members/remove/9",
			wantJSON: true, wantReturnPath: "/admin/groups/4/members", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/groups/4/members/9",
		},
		{
			name: "group client members add POST", method: http.MethodPost, path: "/admin/groups/4/members/clients/add?clientId=7",
			wantJSON: true, wantReturnPath: "/admin/groups/4/members/clients/add", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/groups/4/client-members",
		},
		{
			name: "group client members remove POST", method: http.MethodPost, path: "/admin/groups/4/members/clients/remove/7",
			wantJSON: true, wantReturnPath: "/admin/groups/4/members", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/groups/4/client-members/7",
		},
		{
			name: "group permissions POST", method: http.MethodPost, path: "/admin/groups/4/permissions",
			jsonBody: `{"groupId":4,"assignedPermissionsIds":[11],"expectedPermissionIds":[11]}`,
			wantJSON: true, wantReturnPath: "/admin/groups/4/permissions", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/groups/4/permissions",
		},
		{
			name: "group roles POST", method: http.MethodPost, path: "/admin/groups/4/roles",
			jsonBody: `{"roleIds":[5],"expectedRoleIds":[]}`,
			wantJSON: true, wantReturnPath: "/admin/groups/4/roles", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/groups/4/roles",
		},

		// Roles (note: role permissions confirm is tested in its own subtest with a live draft)
		{
			name: "role new POST", method: http.MethodPost, path: "/admin/roles/new",
			form:           url.Values{"roleIdentifier": {"reviewer"}},
			wantReturnPath: "/admin/roles/new", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/roles",
		},
		{
			name: "role details POST", method: http.MethodPost, path: "/admin/roles/5/details",
			form: url.Values{
				"roleIdentifier":               {"auditor"},
				"expectedRoleIdentifier":       {"auditor"},
				"description":                  {"Audit role"},
				"expectedDescription":          {roleDescB64},
				"visibility":                   {"all_clients"},
				"expectedVisibility":           {"all_clients"},
				"includeInAccessToken":         {"on"},
				"expectedIncludeInAccessToken": {"true"},
				"expectedIncludeInIdToken":     {"false"},
			},
			wantReturnPath: "/admin/roles/5/details", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/roles/5",
		},
		{
			name: "role users add POST", method: http.MethodPost, path: "/admin/roles/5/users/add?userId=9",
			wantJSON: true, wantReturnPath: "/admin/roles/5/users/add", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/roles/5/users",
		},
		{
			name: "role users remove POST", method: http.MethodPost, path: "/admin/roles/5/users/remove/9",
			wantJSON: true, wantReturnPath: "/admin/roles/5/users", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/roles/5/users/9",
		},
		{
			name: "role groups add POST", method: http.MethodPost, path: "/admin/roles/5/groups/add?groupId=4",
			wantJSON: true, wantReturnPath: "/admin/roles/5/groups/add", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/roles/5/groups",
		},
		{
			name: "role groups remove POST", method: http.MethodPost, path: "/admin/roles/5/groups/remove/4",
			wantJSON: true, wantReturnPath: "/admin/roles/5/groups", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/roles/5/groups/4",
		},
		{
			name: "role clients add POST", method: http.MethodPost, path: "/admin/roles/5/clients/add?clientId=7",
			wantJSON: true, wantReturnPath: "/admin/roles/5/clients/add", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/roles/5/clients",
		},
		{
			name: "role clients remove POST", method: http.MethodPost, path: "/admin/roles/5/clients/remove/7",
			wantJSON: true, wantReturnPath: "/admin/roles/5/clients", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/roles/5/clients/7",
		},
		{
			name: "role delete POST", method: http.MethodPost, path: "/admin/roles/5/delete",
			form: url.Values{
				"roleIdentifier":      {"auditor"},
				"expectedUserCount":   {"0"},
				"expectedGroupCount":  {"0"},
				"expectedClientCount": {"0"},
			},
			wantReturnPath: "/admin/roles/5/delete", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/roles/5",
		},

		// Legal documents
		{
			name: "legal document new POST", method: http.MethodPost, path: "/admin/legal-documents/new",
			form:           url.Values{"kind": {"must_accept"}, "shortName": {"privacy"}, "title": {"Privacy"}},
			wantReturnPath: "/admin/legal-documents/new", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/legal-documents",
		},
		{
			name: "legal document draft POST", method: http.MethodPost, path: "/admin/legal-documents/6/draft",
			form:           url.Values{"shortName": {"terms"}, "title": {"Terms"}, "markdown": {"Body"}},
			wantReturnPath: "/admin/legal-documents/6/draft", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/legal-documents/6/draft",
		},
		{
			name: "legal document apps POST", method: http.MethodPost, path: "/admin/legal-documents/6/apps",
			form:           url.Values{"appliesTo": {"all_apps"}},
			wantReturnPath: "/admin/legal-documents/6/apps", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/legal-documents/6/apps",
		},
		{
			name: "legal document publish POST", method: http.MethodPost, path: "/admin/legal-documents/6/publish",
			wantReturnPath: "/admin/legal-documents/6/draft", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/legal-documents/6/publish",
		},
		{
			name: "legal document retire POST", method: http.MethodPost, path: "/admin/legal-documents/6/retire",
			wantReturnPath: "/admin/legal-documents/6/versions", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/legal-documents/6/retire",
		},
		{
			name: "legal document restore POST", method: http.MethodPost, path: "/admin/legal-documents/6/restore",
			wantReturnPath: "/admin/legal-documents/6/versions", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/legal-documents/6/restore",
		},
		{
			name: "legal document delete POST", method: http.MethodPost, path: "/admin/legal-documents/6/delete",
			form:           url.Values{"shortName": {"terms"}},
			wantReturnPath: "/admin/legal-documents/6/delete", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/legal-documents/6",
		},

		// Users
		{
			name: "user new POST", method: http.MethodPost, path: "/admin/users/new?page=2&query=abc",
			form:           url.Values{"email": {"new@example.test"}, "setPasswordType": {"now"}, "password": {"secret-password-123"}},
			wantReturnPath: "/admin/users/new", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/users/create",
		},
		{
			name: "user details POST", method: http.MethodPost, path: "/admin/users/9/details?page=2",
			form:           url.Values{"enabled": {"on"}},
			wantReturnPath: "/admin/users/9/details", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/enabled",
		},
		{
			name: "user profile POST", method: http.MethodPost, path: "/admin/users/9/profile?page=2",
			form:           url.Values{"givenName": {"Ada"}},
			wantReturnPath: "/admin/users/9/profile", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/profile",
		},
		{
			name: "user email POST", method: http.MethodPost, path: "/admin/users/9/email?page=2",
			form:           url.Values{"email": {"updated@example.test"}},
			wantReturnPath: "/admin/users/9/email", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/email",
		},
		{
			name: "user phone POST", method: http.MethodPost, path: "/admin/users/9/phone?page=2",
			form:           url.Values{"phoneNumber": {"+15551234567"}},
			wantReturnPath: "/admin/users/9/phone", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/phone",
		},
		{
			name: "user address POST", method: http.MethodPost, path: "/admin/users/9/address?page=2",
			form:           url.Values{"addressLine1": {"1 Main St"}},
			wantReturnPath: "/admin/users/9/address", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/address",
		},
		{
			name: "user authentication POST password", method: http.MethodPost, path: "/admin/users/9/authentication?page=2",
			form:           url.Values{"newPassword": {"NewPassword123!"}, "otpEnabled": {"on"}},
			wantReturnPath: "/admin/users/9/authentication", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/password",
		},
		{
			name: "user recovery codes removal", method: http.MethodPost, path: "/admin/users/9/authentication/remove-recovery-codes?page=2",
			form:           url.Values{},
			wantReturnPath: "/admin/users/9/authentication", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/users/9/recovery-codes",
		},
		{
			name: "user authentication POST otp", method: http.MethodPost, path: "/admin/users/9/authentication?page=2",
			form:           url.Values{},
			wantReturnPath: "/admin/users/9/authentication", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/otp",
		},
		{
			name: "user connected-clients disconnect POST", method: http.MethodPost, path: "/admin/users/9/connected-clients",
			jsonBody: `{"clientId":7}`,
			wantJSON: true, wantReturnPath: "/admin/users/9/connected-clients", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/users/9/connected-clients/7",
		},
		{
			name: "user export POST", method: http.MethodPost, path: "/admin/users/9/export",
			wantReturnPath: "/admin/users/9/details", wantAPIMethod: http.MethodGet, wantAPIPath: "/api/v1/admin/users/9/export",
		},
		{
			name: "user sessions delete POST", method: http.MethodPost, path: "/admin/users/9/sessions",
			jsonBody: `{"userSessionId":55}`,
			wantJSON: true, wantReturnPath: "/admin/users/9/sessions", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/user-sessions/55",
		},
		{
			name: "user sessions forget remembered browser POST", method: http.MethodPost, path: "/admin/users/9/sessions/remembered-browsers/forget",
			jsonBody: `{"managementId":"0123456789abcdef0123456789abcdef"}`,
			wantJSON: true, wantReturnPath: "/admin/users/9/sessions", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/users/9/remembered-browsers/0123456789abcdef0123456789abcdef",
		},
		{
			name: "user sessions forget all remembered browsers POST", method: http.MethodPost, path: "/admin/users/9/sessions/remembered-browsers/forget-all",
			wantJSON: true, wantReturnPath: "/admin/users/9/sessions", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/users/9/remembered-browsers/forget-all",
		},
		{
			name: "user attribute add POST", method: http.MethodPost, path: "/admin/users/9/attributes/add?page=2",
			form:           url.Values{"attributeKey": {"tier"}, "attributeValue": {"gold"}},
			wantReturnPath: "/admin/users/9/attributes/add", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/user-attributes",
		},
		{
			name: "user attribute edit POST", method: http.MethodPost, path: "/admin/users/9/attributes/edit/19?page=2",
			form:           url.Values{"attributeKey": {"tier"}, "attributeValue": {"silver"}},
			wantReturnPath: "/admin/users/9/attributes/edit/19", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/user-attributes/19",
		},
		{
			name: "user attribute remove POST", method: http.MethodPost, path: "/admin/users/9/attributes/remove/19",
			jsonBody: `{}`,
			wantJSON: true, wantReturnPath: "/admin/users/9/attributes", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/user-attributes/19",
		},
		{
			name: "user permissions POST", method: http.MethodPost, path: "/admin/users/9/permissions",
			jsonBody: `{"assignedPermissionsIds":[11],"expectedPermissionIds":[11]}`,
			wantJSON: true, wantReturnPath: "/admin/users/9/permissions", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/permissions",
		},
		{
			name: "user roles POST", method: http.MethodPost, path: "/admin/users/9/roles",
			jsonBody: `{"roleIds":[5],"expectedRoleIds":[]}`,
			wantJSON: true, wantReturnPath: "/admin/users/9/roles", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/roles",
		},
		{
			name: "user groups POST", method: http.MethodPost, path: "/admin/users/9/groups",
			jsonBody: `{"assignedGroupsIds":[4],"expectedGroupIds":[]}`,
			wantJSON: true, wantReturnPath: "/admin/users/9/groups", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/users/9/groups",
		},
		{
			name: "user delete POST", method: http.MethodPost, path: "/admin/users/9/delete?page=2",
			form:           url.Values{"email": {"user@example.test"}},
			wantReturnPath: "/admin/users/9/delete", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/users/9",
		},
		{
			name: "user picture upload POST", method: http.MethodPost, path: "/admin/users/9/picture",
			uploadField: "picture",
			wantJSON:    true, wantReturnPath: "/admin/users/9/picture", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/users/9/profile-picture",
		},
		{
			name: "user picture DELETE", method: http.MethodDelete, path: "/admin/users/9/picture",
			wantJSON: true, wantReturnPath: "/admin/users/9/picture", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/users/9/profile-picture",
		},

		// Settings
		{
			name: "settings general POST", method: http.MethodPost, path: "/admin/settings/general",
			form:           url.Values{"appName": {"Goiabada"}, "issuer": {"https://auth.example.test"}},
			wantReturnPath: "/admin/settings/general", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/general",
		},
		{
			name: "settings new-user-defaults POST", method: http.MethodPost, path: "/admin/settings/new-user-defaults",
			form:           url.Values{"roleId": {"5"}},
			wantReturnPath: "/admin/settings/general", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/new-user-defaults",
		},
		{
			name: "branding new POST", method: http.MethodPost, path: "/admin/settings/branding/new",
			form:           url.Values{"name": {"Acme"}, "appearance": {"auto"}, "theme": {"blueberry"}, "corners": {"rounded"}, "font": {"system-ui"}, "backgroundFit": {"cover"}},
			wantReturnPath: "/admin/settings/branding/new", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/brands",
		},
		{
			name: "brand asset logo upload POST", method: http.MethodPost, path: "/admin/settings/branding/assets/logo",
			uploadField: "file",
			wantJSON:    true, wantReturnPath: "/admin/settings/branding", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/brand-assets/logo",
		},
		{
			name: "brand asset favicon upload POST", method: http.MethodPost, path: "/admin/settings/branding/assets/favicon",
			uploadField: "file",
			wantJSON:    true, wantReturnPath: "/admin/settings/branding", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/brand-assets/favicon",
		},
		{
			name: "brand asset background upload POST", method: http.MethodPost, path: "/admin/settings/branding/assets/background",
			uploadField: "file",
			wantJSON:    true, wantReturnPath: "/admin/settings/branding", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/brand-assets/background",
		},
		{
			name: "brand asset font upload POST", method: http.MethodPost, path: "/admin/settings/branding/assets/font",
			uploadField: "file",
			wantJSON:    true, wantReturnPath: "/admin/settings/branding", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/brand-assets/font",
		},
		{
			name: "branding edit POST", method: http.MethodPost, path: "/admin/settings/branding/8/edit",
			form:           url.Values{"name": {"Acme"}, "appearance": {"auto"}, "theme": {"blueberry"}, "corners": {"rounded"}, "font": {"system-ui"}, "backgroundFit": {"cover"}},
			wantReturnPath: "/admin/settings/branding/8/edit", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/brands/8",
		},
		{
			name: "branding make-default POST", method: http.MethodPost, path: "/admin/settings/branding/8/make-default",
			wantReturnPath: "/admin/settings/branding/8/edit", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/brands/8/make-default",
		},
		{
			name: "branding delete POST", method: http.MethodPost, path: "/admin/settings/branding/8/delete",
			form:           url.Values{"name": {"Acme"}},
			wantReturnPath: "/admin/settings/branding/8/delete", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/brands/8",
		},
		{
			name: "settings sessions POST", method: http.MethodPost, path: "/admin/settings/sessions",
			form: url.Values{
				"userSessionIdleTimeoutAmount":  {"2"},
				"userSessionIdleTimeoutUnit":    {"hours"},
				"userSessionMaxLifetimeAmount":  {"1"},
				"userSessionMaxLifetimeUnit":    {"days"},
				"maxUserSessionsPerUser":        {"0"},
				"keepSignedIn":                  {"ask"},
				"keepSignedInIdleTimeoutAmount": {"7"},
				"keepSignedInIdleTimeoutUnit":   {"days"},
				"keepSignedInMaxLifetimeAmount": {"30"},
				"keepSignedInMaxLifetimeUnit":   {"days"},
			},
			wantReturnPath: "/admin/settings/sessions", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/sessions",
		},
		{
			name: "settings sign-in-identifier POST", method: http.MethodPost, path: "/admin/settings/sign-in-identifier",
			form: url.Values{
				"identifier": {"username:optional"},
			},
			wantReturnPath: "/admin/settings/sign-in-methods", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/sign-in-identifier",
		},
		{
			name: "settings sign-in-methods POST", method: http.MethodPost, path: "/admin/settings/sign-in-methods",
			form: url.Values{
				"level1": {"pwd"},
				"level2": {"otp"},
			},
			wantReturnPath: "/admin/settings/sign-in-methods", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/sign-in-methods",
		},
		{
			name: "settings remember-browser POST", method: http.MethodPost, path: "/admin/settings/remember-browser",
			form: url.Values{
				"rememberBrowserEnabled": {"true"},
				"lifetimeDays":           {"60"},
			},
			wantReturnPath: "/admin/settings/remember-browser", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/remember-browser",
		},
		{
			name: "settings tokens POST", method: http.MethodPost, path: "/admin/settings/tokens",
			form: url.Values{
				"tokenExpirationAmount":                {"5"},
				"tokenExpirationUnit":                  {"minutes"},
				"refreshTokenOfflineIdleTimeoutAmount": {"30"},
				"refreshTokenOfflineIdleTimeoutUnit":   {"days"},
				"refreshTokenOfflineMaxLifetimeAmount": {"365"},
				"refreshTokenOfflineMaxLifetimeUnit":   {"days"},
			},
			wantReturnPath: "/admin/settings/tokens", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/tokens",
		},
		{
			name: "settings keys rotate POST", method: http.MethodPost, path: "/admin/settings/keys/rotate",
			wantReturnPath: "/admin/settings/keys", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/settings/keys/rotate",
		},
		{
			name: "settings keys revoke POST", method: http.MethodPost, path: "/admin/settings/keys/revoke",
			jsonBody: `{"id":21}`,
			wantJSON: true, wantReturnPath: "/admin/settings/keys", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/settings/keys/21",
		},
		{
			name: "settings email POST", method: http.MethodPost, path: "/admin/settings/email",
			form:           url.Values{"smtpEnabled": {"on"}, "hostOrIP": {"smtp.example.test"}, "port": {"587"}, "password": {"smtp-secret"}},
			wantReturnPath: "/admin/settings/email", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/email",
		},
		{
			name: "settings email send-test POST", method: http.MethodPost, path: "/admin/settings/email/send-test-email",
			form:           url.Values{"destinationEmail": {"admin@example.test"}},
			wantReturnPath: "/admin/settings/email/send-test-email", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/settings/email/send-test",
		},
		{
			name: "settings email template save POST", method: http.MethodPost, path: "/admin/settings/email/templates/verification_code/en",
			form:           url.Values{"subject": {"New Subject"}, "body": {"New body"}},
			wantReturnPath: "/admin/settings/email/templates/verification_code/en", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/email-templates/verification_code/en",
		},
		{
			name: "settings email template reset POST", method: http.MethodPost, path: "/admin/settings/email/templates/verification_code/en/reset",
			wantReturnPath: "/admin/settings/email/templates/verification_code/en", wantAPIMethod: http.MethodDelete, wantAPIPath: "/api/v1/admin/email-templates/verification_code/en",
		},
		{
			name: "settings email template send-test POST", method: http.MethodPost, path: "/admin/settings/email/templates/verification_code/en/send-test",
			jsonBody: `{"to":"admin@example.test","subject":"Test","body":"Body"}`,
			wantJSON: true, wantReturnPath: "/admin/settings/email/templates/verification_code/en", wantAPIMethod: http.MethodPost, wantAPIPath: "/api/v1/admin/email-templates/verification_code/en/send-test",
		},
		{
			name: "settings turnstile POST", method: http.MethodPost, path: "/admin/settings/turnstile",
			form:           url.Values{"turnstileEnabled": {"on"}, "turnstileSiteKey": {"site-key"}, "turnstileSecretKey": {"secret-key"}},
			wantReturnPath: "/admin/settings/turnstile", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/turnstile",
		},
		{
			name: "settings audit-logs POST", method: http.MethodPost, path: "/admin/settings/audit-logs",
			form:           url.Values{"auditLogsInConsoleEnabled": {"on"}, "auditLogsInDatabaseEnabled": {"on"}, "auditLogRetentionDays": {"90"}},
			wantReturnPath: "/admin/settings/audit-logs", wantAPIMethod: http.MethodPut, wantAPIPath: "/api/v1/admin/settings/audit-logs",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			challenged := false
			var callsAfterChallenge []string

			s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				alreadyChallenged := challenged
				if alreadyChallenged {
					callsAfterChallenge = append(callsAfterChallenge, r.Method+" "+r.URL.Path)
				}
				mu.Unlock()

				if r.Method == tc.wantAPIMethod && r.URL.Path == tc.wantAPIPath {
					mu.Lock()
					challenged = true
					mu.Unlock()
					writeStepUpChallenge(w)
					return
				}
				if defaultAdminReadFixture(w, r) {
					return
				}
				t.Errorf("unexpected Admin API request: %s %s", r.Method, r.URL.Path)
				w.WriteHeader(http.StatusNotFound)
			})

			var contentType string
			var body *bytes.Buffer
			switch {
			case tc.uploadField != "":
				contentType, body = multipartUploadBody(t, tc.uploadField, "asset.png")
			case tc.jsonBody != "":
				contentType = "application/json"
				body = bytes.NewBufferString(tc.jsonBody)
			case tc.form != nil:
				contentType = "application/x-www-form-urlencoded"
				body = bytes.NewBufferString(tc.form.Encode())
			}

			rec := serveConsoleRequest(t, s, tc.method, tc.path, cookies, contentType, body, nil)

			mu.Lock()
			wasChallenged := challenged
			followOn := append([]string(nil), callsAfterChallenge...)
			mu.Unlock()

			require.True(t, wasChallenged, "route %s %s did not reach protected API %s %s (status=%d body=%s)",
				tc.method, tc.path, tc.wantAPIMethod, tc.wantAPIPath, rec.Code, rec.Body.String())
			assert.Empty(t, followOn, "must make no follow-on Admin API call after step-up challenge")

			if tc.wantJSON {
				assertStepUpJSONResponse(t, s, rec, tc.wantReturnPath)
			} else {
				assertStepUpRedirectResponse(t, s, rec, tc.wantReturnPath)
				assert.NotContains(t, rec.Body.String(), "super-secret-value")
			}
		})
	}
}

func TestAdminRoutes_StepUpEdgeCases(t *testing.T) {
	t.Run("live entry challenge on ordinary reads overrides cached policy", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, http.MethodGet, r.Method)
			writeStepUpChallenge(w)
		})
		path := "/admin/clients/7/authentication"
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			rec := serveConsoleRequest(t, s, method, path, cookies, "application/x-www-form-urlencoded", bytes.NewBufferString("publicConfidential=public"), nil)
			assertStepUpAuthorizeURL(t, s, stepUpContinueURL(t, rec))
			assertSealedStepUpHandshake(t, s, rec, path)
		}
		rec := serveConsoleRequest(t, s, http.MethodGet, "/admin/get-permissions?resourceId=5", cookies, "", nil, map[string]string{"X-Requested-With": "XMLHttpRequest"})
		assertStepUpJSONResponse(t, s, rec, "/admin")
	})

	t.Run("successful return requires a new explicit read", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/secret" {
				t.Error("unexpected secret read")
				writeStepUpChallenge(w)
				return
			}
			if defaultAdminReadFixture(w, r) {
				return
			}
			http.NotFound(w, r)
		})

		rec := serveConsoleRequest(t, s, http.MethodGet, "/admin/clients/7/authentication?signed_in_again=1", cookies, "", nil, nil)
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `id="showSecretBtn"`)
	})

	t.Run("multi-call client settings stops on step-up at second and third writes without partial-success redraw", func(t *testing.T) {
		for _, failAt := range []string{
			"/api/v1/admin/clients/7/administrative-scopes",
			"/api/v1/admin/clients/7/trusted-first-party",
			"/api/v1/admin/clients/7/brand",
		} {
			t.Run(failAt, func(t *testing.T) {
				var mu sync.Mutex
				var called []string
				s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					called = append(called, r.Method+" "+r.URL.Path)
					mu.Unlock()
					if r.Method == http.MethodPut && r.URL.Path == failAt {
						writeStepUpChallenge(w)
						return
					}
					if r.Method == http.MethodPut {
						writeTestJSON(w, api.ClientResponse{ID: 7, ClientIdentifier: "app-client", Enabled: true})
						return
					}
					if defaultAdminReadFixture(w, r) {
						return
					}
					http.NotFound(w, r)
				})

				expectedClientSettings, err := render.EncodeExpectedSettings(render.ExpectedClientSettingsForm{
					ExpectedClientSettings: api.ExpectedClientSettings{
						DisabledSignInMethods:    []string{},
						ClientIdentifier:         "app-client",
						Enabled:                  true,
						AuthorizationCodeEnabled: true,
					},
				})
				require.NoError(t, err)
				form := url.Values{
					"clientIdentifier":            {"app-client"},
					"description":                 {""},
					"displayName":                 {""},
					"enabled":                     {"on"},
					"administrativeScopesAllowed": {"on"},
					"trustedFirstParty":           {"on"},
					"brandId":                     {"8"},
					"expectedSettings":            {expectedClientSettings},
				}
				rec := serveConsoleRequest(t, s, http.MethodPost, "/admin/clients/7/settings", cookies,
					"application/x-www-form-urlencoded", bytes.NewBufferString(form.Encode()), nil)
				assertStepUpRedirectResponse(t, s, rec, "/admin/clients/7/settings")

				mu.Lock()
				got := append([]string(nil), called...)
				mu.Unlock()
				if failAt == "/api/v1/admin/clients/7/administrative-scopes" {
					assert.NotContains(t, got, "PUT /api/v1/admin/clients/7/brand", "step-up on administrative-scopes must not call brand write")
				}
			})
		}
	})

	t.Run("multi-call client tokens stops on step-up at DPoP write without partial-success redraw", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/dpop" {
				writeStepUpChallenge(w)
				return
			}
			if r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/clients/7/tokens" {
				writeTestJSON(w, api.ClientResponse{ID: 7, ClientIdentifier: "app-client"})
				return
			}
			if defaultAdminReadFixture(w, r) {
				return
			}
			http.NotFound(w, r)
		})

		form := url.Values{
			"tokenExpirationAmount":                {"5"},
			"tokenExpirationUnit":                  {"minutes"},
			"refreshTokenOfflineIdleTimeoutAmount": {"1"},
			"refreshTokenOfflineIdleTimeoutUnit":   {"hours"},
			"refreshTokenOfflineMaxLifetimeAmount": {"2"},
			"refreshTokenOfflineMaxLifetimeUnit":   {"hours"},
			"dpopBoundAccessTokens":                {"on"},
		}
		rec := serveConsoleRequest(t, s, http.MethodPost, "/admin/clients/7/tokens", cookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(form.Encode()), nil)
		assertStepUpRedirectResponse(t, s, rec, "/admin/clients/7/tokens")
	})

	t.Run("multi-call user authentication stops after password step-up without calling OTP update", func(t *testing.T) {
		var mu sync.Mutex
		var called []string
		s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			called = append(called, r.Method+" "+r.URL.Path)
			mu.Unlock()
			if r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/users/9/password" {
				writeStepUpChallenge(w)
				return
			}
			if defaultAdminReadFixture(w, r) {
				return
			}
			http.NotFound(w, r)
		})

		// Omit otpEnabled so both password update and OTP disable would run if the handler continued.
		form := url.Values{"newPassword": {"NewPassword123!"}}
		rec := serveConsoleRequest(t, s, http.MethodPost, "/admin/users/9/authentication", cookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(form.Encode()), nil)
		assertStepUpRedirectResponse(t, s, rec, "/admin/users/9/authentication")

		mu.Lock()
		got := append([]string(nil), called...)
		mu.Unlock()
		assert.NotContains(t, got, "PUT /api/v1/admin/users/9/otp", "step-up on password update must not call OTP update")
	})

	t.Run("client authentication validation redraw skips the secret read", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/clients/7/secret" {
				t.Error("unexpected secret read")
				writeStepUpChallenge(w)
				return
			}
			if defaultAdminReadFixture(w, r) {
				return
			}
			http.NotFound(w, r)
		})

		// Invalid publicConfidential redraws the page.
		form := url.Values{"publicConfidential": {"neither"}}
		rec := serveConsoleRequest(t, s, http.MethodPost, "/admin/clients/7/authentication", cookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(form.Encode()), nil)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `id="authentication-error"`)
	})

	t.Run("role permissions confirm discards draft and returns to permissions tab, never confirm", func(t *testing.T) {
		s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/roles/5/permissions" {
				writeStepUpChallenge(w)
				return
			}
			if defaultAdminReadFixture(w, r) {
				return
			}
			http.NotFound(w, r)
		})

		// Create a real session draft through POST /admin/roles/5/permissions.
		draftRec := serveConsoleRequest(t, s, http.MethodPost, "/admin/roles/5/permissions", cookies,
			"application/json", bytes.NewBufferString(`{"permissionIds":[11],"expectedPermissionIds":[]}`), nil)
		require.Equal(t, http.StatusOK, draftRec.Code, draftRec.Body.String())
		var draftResp struct {
			RedirectURL string `json:"RedirectURL"`
		}
		require.NoError(t, json.Unmarshal(draftRec.Body.Bytes(), &draftResp))
		parsedDraftURL, err := url.Parse(draftResp.RedirectURL)
		require.NoError(t, err)
		draftID := parsedDraftURL.Query().Get("draft")
		require.NotEmpty(t, draftID)

		// Merge any updated session cookies from draft creation.
		sessionCookies := mergeCookies(cookies, draftRec.Result().Cookies())

		// Confirm the draft and hit step-up on PUT /api/v1/admin/roles/5/permissions.
		confirmForm := url.Values{
			"draft":                    {draftID},
			"expectedUserCount":        {"0"},
			"expectedGroupCount":       {"0"},
			"expectedClientCount":      {"0"},
			"expectedReachFingerprint": {""},
		}
		confirmRec := serveConsoleRequest(t, s, http.MethodPost, "/admin/roles/5/permissions/confirm", sessionCookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(confirmForm.Encode()), nil)
		assertStepUpRedirectResponse(t, s, confirmRec, "/admin/roles/5/permissions")

		// Verify the draft was discarded from the session: opening confirm GET redirects back to
		// /admin/roles/5/permissions instead of rendering the discarded draft.
		afterCookies := mergeCookies(sessionCookies, confirmRec.Result().Cookies())
		getConfirmRec := serveConsoleRequest(t, s, http.MethodGet, "/admin/roles/5/permissions/confirm?draft="+url.QueryEscape(draftID), afterCookies, "", nil, nil)
		require.Equal(t, http.StatusFound, getConfirmRec.Code)
		assert.Equal(t, "https://console.example.test/admin/roles/5/permissions", getConfirmRec.Header().Get("Location"))
	})

	t.Run("remember-browser confirm discards draft and returns to remember-browser settings, never confirm", func(t *testing.T) {
		var mu sync.Mutex
		putCount := 0
		s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/remember-browser" {
				mu.Lock()
				putCount++
				mu.Unlock()
				writeStepUpChallenge(w)
				return
			}
			if defaultAdminReadFixture(w, r) {
				return
			}
			http.NotFound(w, r)
		})

		// Initial Save POST disabling remembered browsers renders review directly with hidden body draft ID.
		saveForm := url.Values{
			"rememberBrowserEnabled": {"false"},
			"lifetimeDays":           {"30"},
		}
		reviewRec := serveConsoleRequest(t, s, http.MethodPost, "/admin/settings/remember-browser", cookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(saveForm.Encode()), nil)
		require.Equal(t, http.StatusOK, reviewRec.Code, reviewRec.Body.String())
		draftMatch := regexp.MustCompile(`<input[^>]*name="draft"[^>]*value="([^"]+)"`).FindStringSubmatch(reviewRec.Body.String())
		require.Len(t, draftMatch, 2, "review page must render hidden draft input")
		draftID := draftMatch[1]
		require.NotEmpty(t, draftID)

		sessionCookies := mergeCookies(cookies, reviewRec.Result().Cookies())

		// Confirm POST hits step-up on PUT /api/v1/admin/settings/remember-browser.
		confirmForm := url.Values{
			"draft":                       {draftID},
			"expectedCurrentEnabled":      {"true"},
			"expectedCurrentLifetimeDays": {"30"},
			"proposedEnabled":             {"false"},
			"proposedLifetimeDays":        {"30"},
		}
		confirmRec := serveConsoleRequest(t, s, http.MethodPost, "/admin/settings/remember-browser/confirm", sessionCookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(confirmForm.Encode()), nil)
		assertStepUpRedirectResponse(t, s, confirmRec, "/admin/settings/remember-browser")

		// Replaying the same draft after step-up must fail without another PUT.
		afterCookies := mergeCookies(sessionCookies, confirmRec.Result().Cookies())
		replayRec := serveConsoleRequest(t, s, http.MethodPost, "/admin/settings/remember-browser/confirm", afterCookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(confirmForm.Encode()), nil)
		require.Equal(t, http.StatusFound, replayRec.Code)
		assert.Equal(t, "https://console.example.test/admin/settings/remember-browser", replayRec.Header().Get("Location"))
		mu.Lock()
		gotPuts := putCount
		mu.Unlock()
		assert.Equal(t, 1, gotPuts, "replaying consumed/discarded draft must not send another PUT")
	})

	t.Run("sign-in-methods confirm discards draft and returns to sign-in-methods settings, never confirm", func(t *testing.T) {
		var mu sync.Mutex
		putCount := 0
		s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/sign-in-methods" {
				mu.Lock()
				putCount++
				mu.Unlock()
				writeStepUpChallenge(w)
				return
			}
			if defaultAdminReadFixture(w, r) {
				return
			}
			http.NotFound(w, r)
		})

		saveForm := url.Values{
			"level1": {"pwd"},
			"level2": {"otp", "pin_l2"},
		}
		reviewRec := serveConsoleRequest(t, s, http.MethodPost, "/admin/settings/sign-in-methods", cookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(saveForm.Encode()), nil)
		require.Equal(t, http.StatusOK, reviewRec.Code, reviewRec.Body.String())
		draftMatch := regexp.MustCompile(`<input[^>]*name="draft"[^>]*value="([^"]+)"`).FindStringSubmatch(reviewRec.Body.String())
		require.Len(t, draftMatch, 2, "review page must render hidden draft input")
		draftID := draftMatch[1]
		require.NotEmpty(t, draftID)

		sessionCookies := mergeCookies(cookies, reviewRec.Result().Cookies())

		confirmForm := url.Values{
			"draft":               {draftID},
			"intent":              {"confirm"},
			"expectedSavedLevel1": {`["pwd"]`},
			"expectedSavedLevel2": {`["otp"]`},
			"proposedLevel1":      {`["pwd"]`},
			"proposedLevel2":      {`["otp","pin_l2"]`},
		}
		confirmRec := serveConsoleRequest(t, s, http.MethodPost, "/admin/settings/sign-in-methods/confirm", sessionCookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(confirmForm.Encode()), nil)
		assertStepUpRedirectResponse(t, s, confirmRec, "/admin/settings/sign-in-methods")

		afterCookies := mergeCookies(sessionCookies, confirmRec.Result().Cookies())
		replayRec := serveConsoleRequest(t, s, http.MethodPost, "/admin/settings/sign-in-methods/confirm", afterCookies,
			"application/x-www-form-urlencoded", bytes.NewBufferString(confirmForm.Encode()), nil)
		require.Equal(t, http.StatusFound, replayRec.Code)
		assert.Equal(t, "https://console.example.test/admin/settings/sign-in-methods", replayRec.Header().Get("Location"))
		mu.Lock()
		gotPuts := putCount
		mu.Unlock()
		assert.Equal(t, 1, gotPuts, "replaying consumed/discarded draft must not send another PUT")
	})

	t.Run("scripted JSON saves ignore forged body entity IDs and return to route entity", func(t *testing.T) {
		for _, tc := range []struct {
			name           string
			path           string
			body           string
			wantAPIPath    string
			wantReturnPath string
		}{
			{
				name:           "client redirect-uris ignores body clientId",
				path:           "/admin/clients/7/redirect-uris",
				body:           `{"clientId":999,"redirectURIs":[],"expectedRedirectURIs":[]}`,
				wantAPIPath:    "/api/v1/admin/clients/999/redirect-uris",
				wantReturnPath: "/admin/clients/7/redirect-uris",
			},
			{
				name:           "client sign-out-redirect-uris ignores body clientId",
				path:           "/admin/clients/7/sign-out-redirect-uris",
				body:           `{"clientId":999,"signOutRedirectURIs":[],"expectedSignOutRedirectURIs":[]}`,
				wantAPIPath:    "/api/v1/admin/clients/999/post-logout-redirect-uris",
				wantReturnPath: "/admin/clients/7/sign-out-redirect-uris",
			},
			{
				name:           "client account-return-uris ignores body clientId",
				path:           "/admin/clients/7/account-return-uris",
				body:           `{"clientId":999,"accountReturnURIs":[],"expectedAccountReturnURIs":[]}`,
				wantAPIPath:    "/api/v1/admin/clients/999/account-return-uris",
				wantReturnPath: "/admin/clients/7/account-return-uris",
			},
			{
				name:           "client web-origins ignores body clientId",
				path:           "/admin/clients/7/web-origins",
				body:           `{"clientId":999,"webOrigins":[],"expectedWebOrigins":[]}`,
				wantAPIPath:    "/api/v1/admin/clients/999/web-origins",
				wantReturnPath: "/admin/clients/7/web-origins",
			},
			{
				name:           "group permissions ignores body groupId",
				path:           "/admin/groups/4/permissions",
				body:           `{"groupId":999,"assignedPermissionsIds":[],"expectedPermissionIds":[]}`,
				wantAPIPath:    "/api/v1/admin/groups/999/permissions",
				wantReturnPath: "/admin/groups/4/permissions",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPut && r.URL.Path == tc.wantAPIPath {
						writeStepUpChallenge(w)
						return
					}
					http.NotFound(w, r)
				})
				rec := serveConsoleRequest(t, s, http.MethodPost, tc.path, cookies, "application/json", bytes.NewBufferString(tc.body), nil)
				assertStepUpJSONResponse(t, s, rec, tc.wantReturnPath)
			})
		}
	})

	t.Run("ordinary 401 session-ended and 403 scope refusals stay on existing paths", func(t *testing.T) {
		t.Run("401 invalid_token redirects to session-ended", func(t *testing.T) {
			s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/audit-logs" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusUnauthorized)
					writeTestJSON(w, api.ErrorResponse{
						ErrorCode:        "invalid_token",
						ErrorDescription: "Session ended",
					})
					return
				}
				http.NotFound(w, r)
			})
			form := url.Values{"auditLogRetentionDays": {"90"}}
			rec := serveConsoleRequest(t, s, http.MethodPost, "/admin/settings/audit-logs", cookies,
				"application/x-www-form-urlencoded", bytes.NewBufferString(form.Encode()), nil)
			require.Equal(t, http.StatusFound, rec.Code)
			assert.True(t, strings.HasPrefix(rec.Header().Get("Location"), "/auth/session-ended"))
			assert.False(t, storedTokens(t, s, cookies), "the form refusal clears the tokens before the redirect")
		})

		t.Run("403 carrying INSUFFICIENT_USER_AUTHENTICATION is not step-up", func(t *testing.T) {
			s, cookies := newSignedInConsole(t, adminStepUpScope, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/brand-assets/logo" {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					writeTestJSON(w, api.ErrorResponse{
						ErrorCode:        "INSUFFICIENT_USER_AUTHENTICATION",
						ErrorDescription: "Wrong status",
					})
					return
				}
				http.NotFound(w, r)
			})
			ct, body := multipartUploadBody(t, "file", "logo.png")
			rec := serveConsoleRequest(t, s, http.MethodPost, "/admin/settings/branding/assets/logo", cookies, ct, body, nil)
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
		})
	})
}
