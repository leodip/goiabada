package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var rawAccountKeyPattern = regexp.MustCompile(`\b(account|handler|error|logout_consent)\.[a-z0-9_.]+\b`)

func TestRender_AccountCardTemplates_LTRAndRTLAndNoPasswordConfirm(t *testing.T) {
	type hubLink struct {
		Href        string
		Title       string
		Description string
	}
	type sessionClientRow struct {
		Name string
	}
	type sessionRow struct {
		ID           int64
		IsCurrent    bool
		DeviceName   string
		DeviceType   string
		DeviceOS     string
		Started      time.Time
		LastAccessed time.Time
		IPAddress    string
		Clients      []sessionClientRow
	}
	type rememberedRow struct {
		ManagementID string
		BrowserName  string
		BrowserOS    string
		CreatedAt    time.Time
		LastUsedAt   *time.Time
		ExpiresAt    time.Time
	}
	type appRow struct {
		ClientID          int64
		ClientIdentifier  string
		ClientName        string
		ClientDescription string
		GrantedAt         string
		Permissions       []string
	}
	type legalRow struct {
		Title             string
		Kind              string
		DocumentSlug      string
		VersionLabel      string
		AcceptedAt        string
		ClientName        string
		ClientID          string
		CurrentVersion    string
		IsOutdated        bool
		DocumentURL       string
		DocumentAvailable bool
	}

	templates := []struct {
		file           string
		dataPage       string
		expectBdi      bool
		allowPwdInputs bool // only account_password.html has newPassword/confirmPassword
		bind           map[string]interface{}
	}{
		{
			file:      "/account_hub.html",
			dataPage:  "account-hub",
			expectBdi: true,
			bind: map[string]interface{}{
				"appName":                "Acme",
				"displayName":            "Ada Lovelace",
				"userEmail":              "ada@example.com",
				"userUsername":           "ada",
				"hasPicture":             true,
				"pictureURL":             "/userinfo/picture/sub-1",
				"signOutURL":             "/auth/logout",
				"emailNeedsVerification": true,
				"securityLinks": []hubLink{
					{Href: "/account/password", Title: "Change password", Description: "Update your password."},
				},
				"profileLinks": []hubLink{
					{Href: "/account/profile", Title: "Profile", Description: "Your name and preferences."},
				},
			},
		},
		{
			file:     "/account_deleted.html",
			dataPage: "account-deleted",
			bind:     map[string]interface{}{"appName": "Acme"},
		},
		{
			file:           "/account_password.html",
			dataPage:       "account-password",
			allowPwdInputs: true,
			bind: map[string]interface{}{
				"appName":   "Acme",
				"cardPath":  "/account/password",
				"hubURL":    "/account",
				"minLen":    8,
				"csrfField": "",
			},
		},
		{
			file:      "/account_email.html",
			dataPage:  "account-email",
			expectBdi: true,
			bind: map[string]interface{}{
				"appName":             "Acme",
				"cardPath":            "/account/email",
				"hubURL":              "/account",
				"email":               "ada@example.com",
				"emailVerified":       false,
				"pendingEmail":        "ada.new@example.com",
				"username":            "ada",
				"emailEnabled":        true,
				"emailRequired":       false,
				"usernameEnabled":     true,
				"canRemoveEmail":      true,
				"canVerifyEmail":      true,
				"verifyURL":           "/account/email/verify",
				"usernameAction":      "/account/email/username",
				"removeAction":        "/account/email/remove",
				"cancelPendingAction": "/account/email/pending/cancel",
			},
		},
		{
			file:      "/account_email_verification.html",
			dataPage:  "account-email-verification",
			expectBdi: true,
			bind: map[string]interface{}{
				"appName":         "Acme",
				"verifyAction":    "/account/email/verify",
				"sendAction":      "/account/email/verify/send",
				"emailCardURL":    "/account/email",
				"hubURL":          "/account",
				"targetEmail":     "ada@example.com",
				"isPendingChange": true,
				"canVerify":       true,
				"alreadyVerified": false,
				"cooldownSeconds": 0,
			},
		},
		{
			file:      "/account_otp.html",
			dataPage:  "account-authenticator",
			expectBdi: true,
			bind: map[string]interface{}{
				"appName":       "Acme",
				"cardPath":      "/account/otp",
				"hubURL":        "/account",
				"otpEnabled":    false,
				"qrCodeBase64":  "AAAA",
				"secretKey":     "JBSWY3DPEHPK3PXP",
				"recoveryCodes": []string{"ABCD-1234", "EFGH-5678"},
			},
		},
		{
			file:      "/account_recovery_codes.html",
			dataPage:  "account-recovery-codes",
			expectBdi: true,
			bind: map[string]interface{}{
				"appName":        "Acme",
				"cardPath":       "/account/recovery-codes",
				"hubURL":         "/account",
				"otpEnabled":     true,
				"otpCardURL":     "/account/otp",
				"hasActiveCodes": true,
				"remainingCount": 8,
				"totalCount":     10,
				"newCodes":       []string{"WXYZ-9876"},
			},
		},
		{
			file:     "/account_data.html",
			dataPage: "account-data",
			bind: map[string]interface{}{
				"appName":  "Acme",
				"cardPath": "/account/data",
				"hubURL":   "/account",
			},
		},
		{
			file:      "/account_delete.html",
			dataPage:  "account-delete",
			expectBdi: true,
			bind: map[string]interface{}{
				"appName":   "Acme",
				"cardPath":  "/account/delete?flow=abc",
				"hubURL":    "/account",
				"soleAdmin": false,
				"accountID": "ada@example.com",
			},
		},
		{
			file:      "/account_sessions.html",
			dataPage:  "account-sessions",
			expectBdi: true,
			bind: map[string]interface{}{
				"appName":                 "Acme",
				"hubURL":                  "/account",
				"endSessionAction":        "/account/sessions/end",
				"rememberBrowserEnabled":  true,
				"forgetBrowserAction":     "/account/sessions/remembered-browsers/forget",
				"forgetAllBrowsersAction": "/account/sessions/remembered-browsers/forget-all",
				"sessions": []sessionRow{{
					ID:           42,
					IsCurrent:    true,
					DeviceName:   "Chrome",
					DeviceType:   "desktop",
					DeviceOS:     "Linux",
					Started:      time.Now().Add(-10 * time.Minute),
					LastAccessed: time.Now().Add(-1 * time.Minute),
					IPAddress:    "198.51.100.10",
					Clients:      []sessionClientRow{{Name: "Portal"}},
				}},
				"rememberedBrowsers": []rememberedRow{{
					ManagementID: "mgmt-1",
					BrowserName:  "Chrome",
					BrowserOS:    "Linux",
					CreatedAt:    time.Now().Add(-24 * time.Hour),
					ExpiresAt:    time.Now().Add(24 * time.Hour),
				}},
			},
		},
		{
			file:      "/account_applications.html",
			dataPage:  "account-applications",
			expectBdi: true,
			bind: map[string]interface{}{
				"appName":          "Acme",
				"hubURL":           "/account",
				"disconnectAction": "/account/applications/disconnect",
				"applications": []appRow{{
					ClientID:         1,
					ClientIdentifier: "portal-web",
					ClientName:       "Portal",
					GrantedAt:        "Today",
					Permissions:      []string{"OpenID"},
				}},
			},
		},
		{
			file:     "/account_profile.html",
			dataPage: "account-profile",
			bind: map[string]interface{}{
				"appName":         "Acme",
				"cardPath":        "/account/profile",
				"hubURL":          "/account",
				"givenName":       "Ada",
				"familyName":      "Lovelace",
				"localeOptions":   []struct{ Code, Label string }{{Code: "en-US", Label: "English (US)"}},
				"zoneInfoOptions": []struct{ Value, Label string }{{Value: "UTC", Label: "UTC"}},
				"pageLangOptions": []struct{ Tag, Label string }{{Tag: "en", Label: "English"}},
			},
		},
		{
			file:     "/account_picture.html",
			dataPage: "account-picture",
			bind: map[string]interface{}{
				"appName":      "Acme",
				"uploadAction": "/account/picture",
				"deleteAction": "/account/picture/delete",
				"hubURL":       "/account",
				"hasPicture":   true,
				"pictureURL":   "/userinfo/picture/sub-1",
				"maxSizeBytes": 3 * 1024 * 1024,
			},
		},
		{
			file:     "/account_phone.html",
			dataPage: "account-phone",
			bind: map[string]interface{}{
				"appName":      "Acme",
				"cardPath":     "/account/phone",
				"hubURL":       "/account",
				"countries":    []struct{ Code, Name string }{{Code: "US", Name: "United States"}},
				"phoneCountry": "US",
				"phoneNumber":  "+1 555-0100",
			},
		},
		{
			file:     "/account_address.html",
			dataPage: "account-address",
			bind: map[string]interface{}{
				"appName":       "Acme",
				"cardPath":      "/account/address",
				"hubURL":        "/account",
				"streetAddress": "123 Main St",
			},
		},
		{
			file:     "/account_legal_documents.html",
			dataPage: "account-legal-documents",
			bind: map[string]interface{}{
				"appName": "Acme",
				"hubURL":  "/account",
				"documents": []legalRow{{
					Title:          "Terms of Service",
					VersionLabel:   "v1",
					AcceptedAt:     "Today",
					ClientName:     "Portal",
					CurrentVersion: "v1",
				}},
			},
		},
	}

	brands := &defaultBrandStub{brand: &record.Brand{ID: 1, Appearance: record.BrandAppearanceLight, Theme: "blueberry"}}
	renderer := New(web.TemplateFS(), web.StaticFS(), brands)

	for _, tc := range templates {
		for _, lang := range []string{"en", "ar"} {
			t.Run(tc.file+"/"+lang, func(t *testing.T) {
				ctx := i18n.WithLocale(context.Background(), true, lang)
				ctx = reqctx.WithSettings(ctx, &record.Settings{AppName: "Acme"})
				req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)

				buf, err := renderer.RenderTemplateToBuffer(req, "/layouts/auth_layout.html", tc.file, tc.bind)
				require.NoError(t, err)
				html := buf.String()

				wantDir := "ltr"
				if lang == "ar" {
					wantDir = "rtl"
				}
				assert.Contains(t, html, `<html lang="`+lang+`" dir="`+wantDir+`"`)
				assert.Contains(t, html, `data-page="`+tc.dataPage+`"`)

				// No untranslated catalog keys may leak into rendered HTML.
				matches := rawAccountKeyPattern.FindAllString(html, -1)
				assert.Empty(t, matches, "found raw catalog keys in %s (%s): %v", tc.file, lang, matches)

				if tc.expectBdi {
					assert.Contains(t, html, "<bdi", "expected <bdi> isolation in %s", tc.file)
				}

				// Zero password-confirmation inputs on any card (only Change Password takes newPassword/confirmPassword).
				assert.NotContains(t, html, `name="currentPassword"`, "%s must not ask for current password", tc.file)
				assert.NotContains(t, html, `name="password"`, "%s must not ask for password confirmation", tc.file)
				if !tc.allowPwdInputs {
					assert.NotContains(t, html, `type="password"`, "%s must not render a password input", tc.file)
				}
			})
		}
	}
}
