package server

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/core/api"
)

// Every /admin/settings route opens for the narrowest scope that satisfies its declared abilities
// and refuses a scope without them (#1127 slice 9).
func TestInitRoutes_SettingsRoutesOpenForDeclaredAbilities(t *testing.T) {
	t.Run("narrow settings scopes land on their first open section from /admin", func(t *testing.T) {
		for _, tc := range []struct {
			scope string
			want  string
		}{
			{"openid authserver:manage-branding", "https://console.example.test/admin/settings/branding"},
			{"openid authserver:manage-keys", "https://console.example.test/admin/settings/keys"},
			{"openid authserver:read-audit-log", "https://console.example.test/admin/settings/audit-log-viewer"},
		} {
			t.Run(tc.scope, func(t *testing.T) {
				s, cookies := newSignedInConsole(t, tc.scope, func(w http.ResponseWriter, r *http.Request) {
					http.NotFound(w, r)
				})

				rec := serveRouting(s, http.MethodGet, "/admin", nil, cookies...)
				require.Equal(t, http.StatusFound, rec.Code)
				assert.Equal(t, tc.want, rec.Header().Get("Location"))
			})
		}
	})

	var mu sync.Mutex
	var lastBrandUpdate *api.UpdateBrandRequest

	apiStub := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/general":
			_, _ = w.Write([]byte(`{"appName":"Goiabada","issuer":"https://auth.example.test","passwordPolicy":"nist","pkceRequired":true}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/general":
			_, _ = w.Write([]byte(`{"appName":"Goiabada","issuer":"https://auth.example.test","passwordPolicy":"nist","pkceRequired":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/sign-in-methods":
			_, _ = w.Write([]byte(`{"level1":["pwd"],"level2":["otp"],"methods":[{"id":"pwd","kinds":["knowledge"],"allowedLevels":[1],"requiresEnrollment":true,"fallbackOf":null,"needs":[],"missingNeeds":[],"available":true},{"id":"otp","kinds":["possession"],"allowedLevels":[2],"requiresEnrollment":true,"fallbackOf":null,"needs":[],"missingNeeds":[],"available":true},{"id":"recovery_code","kinds":["possession"],"allowedLevels":[2],"requiresEnrollment":true,"fallbackOf":"otp","needs":[],"missingNeeds":[],"available":true}],"hints":[{"code":"restricted_level1","level":1,"kinds":[]}],"warnings":[],"diagnostics":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/sign-in-methods":
			_, _ = w.Write([]byte(`{"level1":["pwd"],"level2":["otp"],"methods":[{"id":"pwd","kinds":["knowledge"],"allowedLevels":[1],"requiresEnrollment":true,"fallbackOf":null,"needs":[],"missingNeeds":[],"available":true},{"id":"otp","kinds":["possession"],"allowedLevels":[2],"requiresEnrollment":true,"fallbackOf":null,"needs":[],"missingNeeds":[],"available":true},{"id":"recovery_code","kinds":["possession"],"allowedLevels":[2],"requiresEnrollment":true,"fallbackOf":"otp","needs":[],"missingNeeds":[],"available":true}],"hints":[{"code":"restricted_level1","level":1,"kinds":[]}],"warnings":[],"diagnostics":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/remember-browser":
			_, _ = w.Write([]byte(`{"enabled":true,"lifetimeDays":30}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/remember-browser":
			_, _ = w.Write([]byte(`{"enabled":true,"lifetimeDays":60}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/new-user-defaults":
			_, _ = w.Write([]byte(`{"roles":[],"groups":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/new-user-defaults":
			_, _ = w.Write([]byte(`{"roles":[],"groups":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/roles":
			_, _ = w.Write([]byte(`{"roles":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/groups":
			_, _ = w.Write([]byte(`{"groups":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/sessions":
			_, _ = w.Write([]byte(`{"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":86400,"maxUserSessionsPerUser":5,"keepSignedIn":"ask","keepSignedInIdleTimeoutInSeconds":86400,"keepSignedInMaxLifetimeInSeconds":604800}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/sessions":
			_, _ = w.Write([]byte(`{"userSessionIdleTimeoutInSeconds":3600,"userSessionMaxLifetimeInSeconds":86400,"maxUserSessionsPerUser":5,"keepSignedIn":"ask","keepSignedInIdleTimeoutInSeconds":86400,"keepSignedInMaxLifetimeInSeconds":604800}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/tokens":
			_, _ = w.Write([]byte(`{"tokenExpirationInSeconds":300,"refreshTokenOfflineIdleTimeoutInSeconds":2592000,"refreshTokenOfflineMaxLifetimeInSeconds":31536000}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/tokens":
			_, _ = w.Write([]byte(`{"tokenExpirationInSeconds":300,"refreshTokenOfflineIdleTimeoutInSeconds":2592000,"refreshTokenOfflineMaxLifetimeInSeconds":31536000}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/turnstile":
			_, _ = w.Write([]byte(`{"turnstileEnabled":false,"turnstileSiteKey":"","hasTurnstileSecretKey":false}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/turnstile":
			_, _ = w.Write([]byte(`{"turnstileEnabled":false,"turnstileSiteKey":"","hasTurnstileSecretKey":false}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/keys":
			_, _ = w.Write([]byte(`{"keys":[{"id":1,"state":"current","keyIdentifier":"kid-1","type":"RSA","algorithm":"RS256","publicKeyPEM":"---","publicKeyJWK":"{}","publicKeyASN1DER":"AA=="},{"id":2,"state":"previous","keyIdentifier":"kid-0","type":"RSA","algorithm":"RS256","publicKeyPEM":"---","publicKeyJWK":"{}","publicKeyASN1DER":"AA=="}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/settings/keys/rotate":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/settings/keys/2":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/email":
			_, _ = w.Write([]byte(`{"smtpEnabled":true,"smtpHost":"smtp.example.test","smtpPort":587,"smtpEncryption":"starttls","smtpFromEmail":"noreply@example.test"}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/email":
			_, _ = w.Write([]byte(`{"smtpEnabled":false}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/settings/email/send-test":
			_, _ = w.Write([]byte(`{"success":true,"encrypted":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/email-templates":
			_, _ = w.Write([]byte(`{"emailTemplates":[{"id":"password_reset_link","languages":[{"language":"en","status":"default"}]}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/email-templates/password_reset_link":
			_, _ = w.Write([]byte(`{"emailTemplate":{"id":"password_reset_link","hasButton":true,"placeholders":[{"name":"name","required":false,"inSubject":true}],"languages":[{"language":"en","status":"edited","editorText":{"subject":"Reset","buttonLabel":"Open","body":"Hello {{name}}"}}]}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/email-templates/password_reset_link/en":
			_, _ = w.Write([]byte(`{"language":"en","status":"edited","editorText":{"subject":"Reset","buttonLabel":"Open","body":"Hello {{name}}"}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/email-templates/password_reset_link/en":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/email-templates/password_reset_link/en/preview":
			_, _ = w.Write([]byte(`{"subject":"Reset","html":"<html><head></head><body><p>Hello</p></body></html>","text":"Hello"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/email-templates/password_reset_link/en/send-test":
			_, _ = w.Write([]byte(`{"success":true,"encrypted":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/brands":
			_, _ = w.Write([]byte(`{"brands":[{"id":1,"name":"Default","appearance":"auto","theme":"blueberry","corners":"rounded","font":"system-ui","backgroundFit":"cover","isDefault":true,"clientCount":2},{"id":4,"name":"Autumn","appearance":"dark","theme":"plum","corners":"rounded","font":"system-ui","backgroundFit":"cover","isDefault":false,"clientCount":1}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/brand-themes":
			_, _ = w.Write([]byte(`{"brandThemes":[{"key":"blueberry","light":{"canvas":"#ffffff"},"dark":{"canvas":"#111111"}},{"key":"plum","light":{"canvas":"#fefefe"},"dark":{"canvas":"#222222"}}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/brands":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"brand":{"id":9,"name":"Spring","appearance":"auto","theme":"blueberry","corners":"rounded","font":"system-ui","backgroundFit":"cover"}}`))
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/admin/brand-assets/"):
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"brandAsset":{"id":55,"kind":"logo","url":"https://auth.example.test/brand-assets/55?v=abc","contentType":"image/png","width":64,"height":64}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/brands/4":
			_, _ = w.Write([]byte(`{"brand":{"id":4,"name":"Autumn","appearance":"dark","theme":"plum","corners":"rounded","font":"system-ui","backgroundFit":"cover","footerLinks":[{"url":"https://autumn.example/privacy","label":"Privacy"}],"supportEmail":"help@autumn.example","supportUrl":"https://autumn.example/help","supportPhone":"+442079460958","customCss":".auth-card { border-width: 2px; }","isDefault":false,"clientCount":1},"callerCan":{"changeContent":false}}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/brands/4":
			var req api.UpdateBrandRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			lastBrandUpdate = &req
			mu.Unlock()
			_, _ = w.Write([]byte(`{"brand":{"id":4,"name":"Autumn","appearance":"light","theme":"blueberry","corners":"rounded","font":"system-ui","backgroundFit":"cover","customCss":".auth-card { border-width: 2px; }"}}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/admin/brands/4/make-default":
			_, _ = w.Write([]byte(`{"brand":{"id":4,"name":"Autumn","isDefault":true}}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/admin/brands/4":
			_, _ = w.Write([]byte(`{"success":true}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/settings/audit-logs":
			_, _ = w.Write([]byte(`{"auditLogsInConsoleEnabled":true,"auditLogsInDatabaseEnabled":true,"auditLogRetentionDays":180}`))
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/admin/settings/audit-logs":
			_, _ = w.Write([]byte(`{"auditLogsInConsoleEnabled":true,"auditLogsInDatabaseEnabled":true,"auditLogRetentionDays":180}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/audit-logs":
			_, _ = w.Write([]byte(`{"auditLogs":[],"total":0,"page":1,"pageSize":20}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/admin/audit-logs/event-types":
			_, _ = w.Write([]byte(`{"auditEventTypes":["user_signed_in"]}`))
		default:
			http.NotFound(w, r)
		}
	}

	makeUploadBody := func() ([]byte, string) {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		part, err := mw.CreateFormFile("file", "asset.png")
		require.NoError(t, err)
		_, err = io.WriteString(part, "pngdata")
		require.NoError(t, err)
		require.NoError(t, mw.Close())
		return buf.Bytes(), mw.FormDataContentType()
	}
	uploadBytes, uploadCT := makeUploadBody()

	cases := []struct {
		name         string
		method       string
		path         string
		body         []byte
		contentType  string
		allowedScope string
		refusedScope string
		wantStatus   int
		xhr          bool
	}{
		{"general get", http.MethodGet, "/admin/settings/general", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"general post", http.MethodPost, "/admin/settings/general", []byte("appName=Goiabada&issuer=https%3A%2F%2Fauth.example.test&passwordPolicy=nist&pkceRequired=on"), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"sign-in-methods get", http.MethodGet, "/admin/settings/sign-in-methods", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"sign-in-methods post", http.MethodPost, "/admin/settings/sign-in-methods", []byte("level1=pwd&level2=otp"), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"sign-in-methods confirm post", http.MethodPost, "/admin/settings/sign-in-methods/confirm", []byte("draft=missing"), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"remember-browser get", http.MethodGet, "/admin/settings/remember-browser", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"remember-browser post", http.MethodPost, "/admin/settings/remember-browser", []byte("rememberBrowserEnabled=true&lifetimeDays=60"), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"remember-browser confirm post", http.MethodPost, "/admin/settings/remember-browser/confirm", []byte("draft=missing"), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"new-user-defaults post (manage-settings + manage-users)", http.MethodPost, "/admin/settings/new-user-defaults", []byte(""), "application/x-www-form-urlencoded", "openid authserver:manage-settings authserver:manage-users", "openid authserver:manage-settings", http.StatusFound, false},
		{"new-user-defaults post (manage-settings + grant-permissions)", http.MethodPost, "/admin/settings/new-user-defaults", []byte(""), "application/x-www-form-urlencoded", "openid authserver:manage-settings authserver:grant-permissions", "openid authserver:read-settings authserver:manage-users", http.StatusFound, false},
		{"new-user-defaults post (manage)", http.MethodPost, "/admin/settings/new-user-defaults", []byte(""), "application/x-www-form-urlencoded", "openid authserver:manage", "openid authserver:grant-permissions", http.StatusFound, false},
		{"sessions get", http.MethodGet, "/admin/settings/sessions", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"sessions post", http.MethodPost, "/admin/settings/sessions", []byte("userSessionIdleTimeoutAmount=1&userSessionIdleTimeoutUnit=hours&userSessionMaxLifetimeAmount=1&userSessionMaxLifetimeUnit=days&maxUserSessionsPerUser=5&keepSignedIn=ask&keepSignedInIdleTimeoutAmount=1&keepSignedInIdleTimeoutUnit=days&keepSignedInMaxLifetimeAmount=7&keepSignedInMaxLifetimeUnit=days"), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"tokens get", http.MethodGet, "/admin/settings/tokens", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"tokens post", http.MethodPost, "/admin/settings/tokens", []byte("tokenExpirationAmount=5&tokenExpirationUnit=minutes&refreshTokenOfflineIdleTimeoutAmount=30&refreshTokenOfflineIdleTimeoutUnit=days&refreshTokenOfflineMaxLifetimeAmount=365&refreshTokenOfflineMaxLifetimeUnit=days"), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"turnstile get", http.MethodGet, "/admin/settings/turnstile", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"turnstile post", http.MethodPost, "/admin/settings/turnstile", []byte("turnstileSiteKey="), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"branding list", http.MethodGet, "/admin/settings/branding", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"branding new get", http.MethodGet, "/admin/settings/branding/new", nil, "", "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusOK, false},
		{"branding new post", http.MethodPost, "/admin/settings/branding/new", []byte("name=Spring&appearance=auto&theme=blueberry&corners=rounded&font=system-ui&backgroundFit=cover"), "application/x-www-form-urlencoded", "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusFound, false},
		{"branding asset logo", http.MethodPost, "/admin/settings/branding/assets/logo", uploadBytes, uploadCT, "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusOK, true},
		{"branding asset favicon", http.MethodPost, "/admin/settings/branding/assets/favicon", uploadBytes, uploadCT, "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusOK, true},
		{"branding asset background", http.MethodPost, "/admin/settings/branding/assets/background", uploadBytes, uploadCT, "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusOK, true},
		{"branding asset font", http.MethodPost, "/admin/settings/branding/assets/font", uploadBytes, uploadCT, "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusOK, true},
		{"branding palette check", http.MethodPost, "/admin/settings/branding/palette-check", []byte("paletteMode=basic&appearance=auto&palette-light-canvas=%23ffffff&palette-light-surface=%23f8fafc&palette-light-ink=%230f172a&palette-light-brand=%232456c4&palette-dark-canvas=%230b1120&palette-dark-surface=%23111827&palette-dark-ink=%23f8fafc&palette-dark-brand=%2360a5fa"), "application/x-www-form-urlencoded", "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusOK, true},
		{"branding edit get", http.MethodGet, "/admin/settings/branding/4/edit", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"branding edit post", http.MethodPost, "/admin/settings/branding/4/edit", []byte("name=Autumn&appearance=light&theme=blueberry&corners=rounded&font=system-ui&backgroundFit=cover"), "application/x-www-form-urlencoded", "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusFound, false},
		{"branding make default", http.MethodPost, "/admin/settings/branding/4/make-default", nil, "application/x-www-form-urlencoded", "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusFound, false},
		{"branding delete get", http.MethodGet, "/admin/settings/branding/4/delete", nil, "", "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusOK, false},
		{"branding delete post", http.MethodPost, "/admin/settings/branding/4/delete", []byte("name=Autumn"), "application/x-www-form-urlencoded", "openid authserver:manage-branding", "openid authserver:read-settings", http.StatusFound, false},
		{"keys get", http.MethodGet, "/admin/settings/keys", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"keys rotate post", http.MethodPost, "/admin/settings/keys/rotate", nil, "application/x-www-form-urlencoded", "openid authserver:manage-keys", "openid authserver:read-settings", http.StatusFound, false},
		{"keys revoke post", http.MethodPost, "/admin/settings/keys/revoke", []byte(`{"id":2}`), "application/json", "openid authserver:manage-keys", "openid authserver:read-settings", http.StatusOK, true},
		{"email get", http.MethodGet, "/admin/settings/email", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"email post", http.MethodPost, "/admin/settings/email", []byte(""), "application/x-www-form-urlencoded", "openid authserver:manage", "openid authserver:manage-settings", http.StatusFound, false},
		{"email send-test get", http.MethodGet, "/admin/settings/email/send-test-email", nil, "", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusOK, false},
		{"email send-test post", http.MethodPost, "/admin/settings/email/send-test-email", []byte("destinationEmail=test%40example.test"), "application/x-www-form-urlencoded", "openid authserver:manage-settings", "openid authserver:read-settings", http.StatusFound, false},
		{"email templates list", http.MethodGet, "/admin/settings/email/templates", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusOK, false},
		{"email template open", http.MethodGet, "/admin/settings/email/templates/password_reset_link", nil, "", "openid authserver:read-settings", "openid authserver:read-users", http.StatusFound, false},
		{"email template editor get", http.MethodGet, "/admin/settings/email/templates/password_reset_link/en", nil, "", "openid authserver:read-settings", "openid authserver:manage-branding", http.StatusOK, false},
		{"email template editor post", http.MethodPost, "/admin/settings/email/templates/password_reset_link/en", []byte("subject=Reset&buttonLabel=Open&body=Hello"), "application/x-www-form-urlencoded", "openid authserver:manage", "openid authserver:manage-settings", http.StatusFound, false},
		{"email template reset post", http.MethodPost, "/admin/settings/email/templates/password_reset_link/en/reset", nil, "application/x-www-form-urlencoded", "openid authserver:manage", "openid authserver:manage-settings", http.StatusFound, false},
		{"email template preview post", http.MethodPost, "/admin/settings/email/templates/password_reset_link/en/preview", []byte(`{"subject":"Reset","buttonLabel":"Open","body":"Hello"}`), "application/json", "openid authserver:read-settings", "openid authserver:manage-branding", http.StatusOK, true},
		{"email template preview-frame post", http.MethodPost, "/admin/settings/email/templates/password_reset_link/en/preview-frame", []byte("subject=Reset&buttonLabel=Open&body=Hello"), "application/x-www-form-urlencoded", "openid authserver:read-settings", "openid authserver:manage-branding", http.StatusOK, false},
		{"email template send-test post", http.MethodPost, "/admin/settings/email/templates/password_reset_link/en/send-test", []byte(`{"to":"test@example.test","subject":"Reset","buttonLabel":"Open","body":"Hello"}`), "application/json", "openid authserver:manage", "openid authserver:manage-settings", http.StatusOK, true},
		{"audit-logs settings get", http.MethodGet, "/admin/settings/audit-logs", nil, "", "openid authserver:read-audit-log", "openid authserver:read-users", http.StatusOK, false},
		{"audit-logs settings post", http.MethodPost, "/admin/settings/audit-logs", []byte("auditLogRetentionDays=180"), "application/x-www-form-urlencoded", "openid authserver:manage", "openid authserver:manage-settings", http.StatusFound, false},
		{"audit-log viewer get", http.MethodGet, "/admin/settings/audit-log-viewer", nil, "", "openid authserver:read-audit-log", "openid authserver:read-settings", http.StatusOK, false},
	}

	serveReq := func(s *Server, method, path string, body []byte, contentType string, cookies []*http.Cookie, xhr bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if method == http.MethodPost {
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		if xhr {
			req.Header.Set("X-Requested-With", "XMLHttpRequest")
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		rec := httptest.NewRecorder()
		s.router.ServeHTTP(rec, req)
		return rec
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			lastBrandUpdate = nil
			mu.Unlock()

			sAllowed, cookiesAllowed := newSignedInConsole(t, tc.allowedScope, apiStub)
			gotAllowed := serveReq(sAllowed, tc.method, tc.path, tc.body, tc.contentType, cookiesAllowed, tc.xhr)
			assert.Equal(t, tc.wantStatus, gotAllowed.Code, "allowed scope %q on %s %s: %s", tc.allowedScope, tc.method, tc.path, gotAllowed.Body.String())
			if tc.wantStatus == http.StatusFound {
				assert.False(t, strings.HasPrefix(gotAllowed.Header().Get("Location"), "/unauthorized"),
					"allowed scope %q must not redirect to /unauthorized, got %q", tc.allowedScope, gotAllowed.Header().Get("Location"))
			}
			if tc.path == "/admin/settings/branding/4/edit" && tc.method == http.MethodPost {
				mu.Lock()
				upd := lastBrandUpdate
				mu.Unlock()
				require.NotNil(t, upd)
				assert.Equal(t, ".auth-card { border-width: 2px; }", upd.CustomCSS, "manage-branding save must send back stored customCss")
				assert.Equal(t, "help@autumn.example", upd.SupportEmail)
				assert.Equal(t, "https://autumn.example/help", upd.SupportURL)
				assert.Equal(t, "+442079460958", upd.SupportPhone)
				assert.Equal(t, []api.BrandFooterLink{{URL: "https://autumn.example/privacy", Label: "Privacy"}}, upd.FooterLinks)
			}

			called := false
			sRefused, cookiesRefused := newSignedInConsole(t, tc.refusedScope, func(w http.ResponseWriter, r *http.Request) {
				called = true
				apiStub(w, r)
			})
			gotRefused := serveReq(sRefused, tc.method, tc.path, tc.body, tc.contentType, cookiesRefused, tc.xhr)
			if tc.xhr {
				assert.Equal(t, http.StatusForbidden, gotRefused.Code, "refused XHR scope %q on %s %s", tc.refusedScope, tc.method, tc.path)
			} else {
				assert.Equal(t, http.StatusFound, gotRefused.Code, "refused scope %q on %s %s", tc.refusedScope, tc.method, tc.path)
				assert.True(t, strings.HasPrefix(gotRefused.Header().Get("Location"), "/unauthorized"),
					"refused scope %q should redirect to /unauthorized, got %q", tc.refusedScope, gotRefused.Header().Get("Location"))
			}
			assert.False(t, called, "refused route must not call the Admin API")
		})
	}

	t.Run("general GET fetches role and group pickers only for new-user-defaults writers", func(t *testing.T) {
		for _, tc := range []struct {
			scope       string
			wantPickers bool
		}{
			{"openid authserver:read-settings", false},
			{"openid authserver:admin-read", false},
			{"openid authserver:manage-settings", false},
			{"openid authserver:manage-settings authserver:manage-users", true},
		} {
			t.Run(tc.scope, func(t *testing.T) {
				var seenPaths []string
				s, cookies := newSignedInConsole(t, tc.scope, func(w http.ResponseWriter, r *http.Request) {
					seenPaths = append(seenPaths, r.URL.Path)
					apiStub(w, r)
				})
				rec := serveReq(s, http.MethodGet, "/admin/settings/general", nil, "", cookies, false)
				require.Equal(t, http.StatusOK, rec.Code)
				assert.Contains(t, seenPaths, "/api/v1/admin/settings/general")
				assert.Contains(t, seenPaths, "/api/v1/admin/settings/new-user-defaults")
				if tc.wantPickers {
					assert.Contains(t, seenPaths, "/api/v1/admin/roles")
					assert.Contains(t, seenPaths, "/api/v1/admin/groups")
				} else {
					assert.NotContains(t, seenPaths, "/api/v1/admin/roles")
					assert.NotContains(t, seenPaths, "/api/v1/admin/groups")
				}
			})
		}
	})
}
