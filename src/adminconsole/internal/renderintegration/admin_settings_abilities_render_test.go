package renderintegration

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/core/api"
)

func TestRender_AdminSettings_Abilities(t *testing.T) {
	settings := &api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: false}
	renderer := partialAccessRenderer()

	t.Run("General, Sessions, Tokens and Turnstile draw read-only for read-settings and editable for manage-settings", func(t *testing.T) {
		generalBind := func() map[string]interface{} {
			s := adminsettingshandlers.SettingsGeneral{
				AppName:                 "Acme",
				Issuer:                  "https://idp.acme.test",
				PasswordPolicy:          "nist",
				SelfRegistrationEnabled: true,
				SelfRegistrationRequiresEmailVerification: true,
				PKCERequired:           true,
				AccountDeletionEnabled: true,
			}
			return map[string]interface{}{"settings": s, "storedSettings": s}
		}
		readerGen := renderPageWithScope(t, renderer, "/admin/settings/general", "/layouts/menu_layout.html", "/admin_settings_general.html",
			generalBind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerGen, "<bdi>Acme</bdi>")
		assert.Contains(t, readerGen, `<bdi dir="ltr">https://idp.acme.test</bdi>`)
		assert.Contains(t, readerGen, "Email isn&#39;t set up, so nobody can register while email verification is required.")
		assert.NotContains(t, readerGen, `<form`)
		assert.NotContains(t, readerGen, `id="btnSave"`)
		assert.NotContains(t, readerGen, `admin-settings-general.js`)

		writerGen := renderPageWithScope(t, renderer, "/admin/settings/general", "/layouts/menu_layout.html", "/admin_settings_general.html",
			generalBind(), nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, writerGen, `<form`)
		assert.Contains(t, writerGen, `id="btnSave"`)
		assert.Contains(t, writerGen, `admin-settings-general.js`)
		assert.Contains(t, writerGen, `id="newUserDefaultsPanel"`, "manage-settings alone sees New users read-only")
		assert.NotContains(t, writerGen, `id="formNewUserDefaults"`, "manage-settings alone gets no New users form")
		assert.NotContains(t, writerGen, `id="btnSaveNewUserDefaults"`, "manage-settings alone gets no New users Save")

		// A reader who can independently browse roles and groups still sees read-only New users.
		adminReadBind := generalBind()
		adminReadBind["newUserDefaultRoles"] = []api.NewUserDefaultRoleResponse{{ID: 10, RoleIdentifier: "customer"}}
		adminReadBind["newUserDefaultGroups"] = []api.NewUserDefaultGroupResponse{{ID: 30, GroupIdentifier: "everyone"}}
		adminReaderGen := renderPageWithScope(t, renderer, "/admin/settings/general", "/layouts/menu_layout.html", "/admin_settings_general.html",
			adminReadBind, nil, "openid authserver:admin-read", "en", settings)
		assert.Contains(t, adminReaderGen, `<bdi dir="ltr">customer</bdi>`)
		assert.Contains(t, adminReaderGen, `<bdi dir="ltr">everyone</bdi>`)
		assert.NotContains(t, adminReaderGen, `id="formNewUserDefaults"`)
		assert.NotContains(t, adminReaderGen, `id="btnSaveNewUserDefaults"`)

		// A defaults writer sees both forms independently.
		for _, writerScope := range []string{
			"openid authserver:manage-settings authserver:manage-users",
			"openid authserver:manage-settings authserver:grant-permissions",
			"openid authserver:manage",
		} {
			defaultsWriterGen := renderPageWithScope(t, renderer, "/admin/settings/general", "/layouts/menu_layout.html", "/admin_settings_general.html",
				generalBind(), nil, writerScope, "en", settings)
			assert.Contains(t, defaultsWriterGen, `id="btnSave"`, writerScope)
			assert.Contains(t, defaultsWriterGen, `id="formNewUserDefaults"`, writerScope)
			assert.Contains(t, defaultsWriterGen, `id="btnSaveNewUserDefaults"`, writerScope)
		}

		sessionsBind := func() map[string]interface{} {
			return map[string]interface{}{
				"settings": adminsettingshandlers.SettingsSessionGet{
					UserSessionIdleTimeoutInSeconds:  3600,
					UserSessionMaxLifetimeInSeconds:  86400,
					MaxUserSessionsPerUser:           5,
					KeepSignedIn:                     "ask",
					KeepSignedInIdleTimeoutInSeconds: 86400,
					KeepSignedInMaxLifetimeInSeconds: 604800,
				},
			}
		}
		readerSess := renderPageWithScope(t, renderer, "/admin/settings/sessions", "/layouts/menu_layout.html", "/admin_settings_sessions.html",
			sessionsBind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerSess, "1 hour")
		assert.Contains(t, readerSess, "1 day")
		assert.Contains(t, readerSess, "7 days")
		assert.NotContains(t, readerSess, "3600 seconds")
		assert.NotContains(t, readerSess, "86400 seconds")
		assert.NotContains(t, readerSess, "604800 seconds")
		assert.Contains(t, readerSess, "Let each user choose")
		assert.Contains(t, readerSess, "Session time limits")
		assert.Contains(t, readerSess, "Regular sessions")
		assert.Contains(t, readerSess, "Sessions for users who choose to stay signed in on this browser")
		assert.NotContains(t, readerSess, `<form`)
		assert.NotContains(t, readerSess, `id="btnSave"`)
		assert.NotContains(t, readerSess, `admin-settings-sessions.js`)

		writerSess := renderPageWithScope(t, renderer, "/admin/settings/sessions", "/layouts/menu_layout.html", "/admin_settings_sessions.html",
			sessionsBind(), nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, writerSess, `id="btnSave"`)
		assert.Contains(t, writerSess, `admin-settings-sessions.js`)

		tokensBind := func() map[string]interface{} {
			return map[string]interface{}{
				"settings": adminsettingshandlers.SettingsTokenGet{
					TokenExpirationInSeconds:                300,
					RefreshTokenOfflineIdleTimeoutInSeconds: 2592000,
					RefreshTokenOfflineMaxLifetimeInSeconds: 31536000,
					IncludeOpenIDConnectClaimsInAccessToken: true,
				},
			}
		}
		readerTok := renderPageWithScope(t, renderer, "/admin/settings/tokens", "/layouts/menu_layout.html", "/admin_settings_tokens.html",
			tokensBind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerTok, "5 minutes")
		assert.Contains(t, readerTok, "30 days")
		assert.Contains(t, readerTok, "365 days")
		assert.NotContains(t, readerTok, "300 seconds")
		assert.NotContains(t, readerTok, "2592000 seconds")
		assert.NotContains(t, readerTok, "31536000 seconds")
		assert.NotContains(t, readerTok, `<form`)
		assert.NotContains(t, readerTok, `id="btnSave"`)

		writerTok := renderPageWithScope(t, renderer, "/admin/settings/tokens", "/layouts/menu_layout.html", "/admin_settings_tokens.html",
			tokensBind(), nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, writerTok, `id="btnSave"`)

		turnstileBind := func() map[string]interface{} {
			return map[string]interface{}{
				"settings": adminsettingshandlers.SettingsTurnstile{
					TurnstileEnabled:      true,
					TurnstileSiteKey:      "0x4AAAAAA",
					HasTurnstileSecretKey: true,
					SavedTurnstileEnabled: true,
				},
				"authServerHost": "idp.acme.test",
			}
		}
		readerTurn := renderPageWithScope(t, renderer, "/admin/settings/turnstile", "/layouts/menu_layout.html", "/admin_settings_turnstile.html",
			turnstileBind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerTurn, "0x4AAAAAA")
		assert.Contains(t, readerTurn, "Saved")
		assert.NotContains(t, readerTurn, `<form`)
		assert.NotContains(t, readerTurn, `id="btnSave"`)
		assert.NotContains(t, readerTurn, `admin-settings-turnstile.js`)

		writerTurn := renderPageWithScope(t, renderer, "/admin/settings/turnstile", "/layouts/menu_layout.html", "/admin_settings_turnstile.html",
			turnstileBind(), nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, writerTurn, `id="btnSave"`)
		assert.Contains(t, writerTurn, `admin-settings-turnstile.js`)

		rememberBrowserBind := func() map[string]interface{} {
			return map[string]interface{}{
				"settings": adminsettingshandlers.SettingsRememberBrowser{
					Enabled:         "true",
					LifetimeDays:    "30",
					EnabledBool:     true,
					LifetimeDaysInt: 30,
				},
			}
		}
		readerRB := renderPageWithScope(t, renderer, "/admin/settings/remember-browser", "/layouts/menu_layout.html", "/admin_settings_remember_browser.html",
			rememberBrowserBind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerRB, "30 days")
		assert.Contains(t, readerRB, "Enabled")
		assert.Contains(t, readerRB, `href="/admin/settings/sessions"`)
		assert.Contains(t, readerRB, "A password plus a copied cookie can skip the one-time code")
		assert.NotContains(t, readerRB, `<form`)
		assert.NotContains(t, readerRB, `id="btnSave"`)

		writerRB := renderPageWithScope(t, renderer, "/admin/settings/remember-browser", "/layouts/menu_layout.html", "/admin_settings_remember_browser.html",
			rememberBrowserBind(), nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, writerRB, `<form`)
		assert.Contains(t, writerRB, `id="btnSave"`)

		signInMethodsBind := func() map[string]interface{} {
			pwd := adminsettingshandlers.SignInMethodRow{
				ID: "pwd", DOMID: "level1-pwd", Name: "Password", Checked: true, Available: true,
				Kinds: []adminsettingshandlers.SignInMethodLabelItem{{ID: "knowledge", Label: "Knowledge"}},
			}
			otp := adminsettingshandlers.SignInMethodRow{
				ID: "otp", DOMID: "level2-otp", Name: "Authenticator app", Checked: true, Available: true,
				Kinds:     []adminsettingshandlers.SignInMethodLabelItem{{ID: "possession", Label: "Possession"}},
				Fallbacks: []adminsettingshandlers.SignInMethodFallbackItem{{ID: "recovery_code", Name: "Recovery codes"}},
			}
			return map[string]interface{}{
				"view": adminsettingshandlers.SettingsSignInMethodsView{
					Level1: adminsettingshandlers.SignInMethodsLevelView{
						Level:               1,
						Methods:             []adminsettingshandlers.SignInMethodRow{pwd},
						SelectedMethods:     []adminsettingshandlers.SignInMethodRow{pwd},
						HasFocusableControl: true,
						Hints:               []adminsettingshandlers.SignInMethodAdviceItem{{Code: "restricted_level1", Level: 1, Message: "Users without a password cannot sign in."}},
					},
					Level2: adminsettingshandlers.SignInMethodsLevelView{
						Level:               2,
						Methods:             []adminsettingshandlers.SignInMethodRow{otp},
						SelectedMethods:     []adminsettingshandlers.SignInMethodRow{otp},
						HasFocusableControl: true,
					},
				},
			}
		}
		readerSIM := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html",
			signInMethodsBind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, readerSIM, "Password")
		assert.Contains(t, readerSIM, "Authenticator app")
		assert.Contains(t, readerSIM, "Recovery codes")
		assert.Contains(t, readerSIM, "Users without a password cannot sign in.")
		assert.NotContains(t, readerSIM, `<form`)
		assert.NotContains(t, readerSIM, `id="btnSave"`)

		writerSIM := renderPageWithScope(t, renderer, "/admin/settings/sign-in-methods", "/layouts/menu_layout.html", "/admin_settings_sign_in_methods.html",
			signInMethodsBind(), nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, writerSIM, `<form`)
		assert.Contains(t, writerSIM, `id="btnSave"`)
	})

	t.Run("Keys gates Rotate and Revoke on keys.write while keeping public key viewers for keys.read", func(t *testing.T) {
		now := time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC)
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"keys": []adminsettingshandlers.SettingsKey{
					{ID: 1, State: "current", KeyIdentifier: "kid-1", Type: "RSA", Algorithm: "RS256", CreatedAt: &now, PublicKeyPEM: "PEM", PublicKeyJWK: "{}", PublicKeyASN1DER: "DER"},
					{ID: 2, State: "previous", KeyIdentifier: "kid-0", Type: "RSA", Algorithm: "RS256", CreatedAt: &now, PublicKeyPEM: "PEM", PublicKeyJWK: "{}", PublicKeyASN1DER: "DER"},
				},
				"hasPreviousKey": true,
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/settings/keys", "/layouts/menu_layout.html", "/admin_settings_keys.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `data-public-key="kid-1"`)
		assert.Contains(t, reader, `admin-settings-keys.js`)
		assert.NotContains(t, reader, `id="btnRotate"`)
		assert.NotContains(t, reader, `/admin/settings/keys/rotate`)
		assert.NotContains(t, reader, `/admin/settings/keys/revoke`)
		assert.NotContains(t, reader, `row-actions.js`)
		assert.NotContains(t, reader, `id="confirmRotate_modalDialog"`)
		assert.NotContains(t, reader, `id="revokeKey_modalDialog"`)

		writer := renderPageWithScope(t, renderer, "/admin/settings/keys", "/layouts/menu_layout.html", "/admin_settings_keys.html",
			bind(), nil, "openid authserver:manage-keys", "en", settings)
		assert.Contains(t, writer, `id="btnRotate"`)
		assert.Contains(t, writer, `/admin/settings/keys/revoke`)
		assert.Contains(t, writer, `row-actions.js`)
	})

	t.Run("Branding list gates New brand and Delete on brands.write and email templates link on settings.read", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"brands": []adminsettingshandlers.BrandRow{
					{BrandResponse: api.BrandResponse{ID: 1, Name: "Default", Appearance: "auto", Theme: "blueberry", IsDefault: true, ClientCount: 1}, AppearanceName: "Automatic", ThemeName: "Blueberry"},
					{BrandResponse: api.BrandResponse{ID: 4, Name: "Autumn", Appearance: "dark", Theme: "plum", IsDefault: false, ClientCount: 2}, AppearanceName: "Dark", ThemeName: "Plum"},
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/settings/branding", "/layouts/menu_layout.html", "/admin_settings_branding.html",
			bind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `/admin/settings/branding/4/edit`)
		assert.Contains(t, reader, `/admin/settings/email/templates`)
		assert.NotContains(t, reader, `/admin/settings/branding/new`)
		assert.NotContains(t, reader, `/admin/settings/branding/4/delete`)

		brandMgr := renderPageWithScope(t, renderer, "/admin/settings/branding", "/layouts/menu_layout.html", "/admin_settings_branding.html",
			bind(), nil, "openid authserver:manage-branding", "en", settings)
		assert.Contains(t, brandMgr, `/admin/settings/branding/new`)
		assert.Contains(t, brandMgr, `/admin/settings/branding/4/delete`)
		assert.NotContains(t, brandMgr, `/admin/settings/email/templates`, "manage-branding has no settings.read so email templates link must not show")
	})

	t.Run("Branding New and Edit gate content fields on full-administrator and callerCan.changeContent, and uploads/palette-check on brands.write", func(t *testing.T) {
		editBind := func(changeContent bool) map[string]interface{} {
			return map[string]interface{}{
				"isNew":           false,
				"storedBrand":     api.BrandResponse{ID: 4, Name: "Autumn", Appearance: "dark", Theme: "plum", ClientCount: 1, CustomCSS: ".auth-card { border-width: 2px; }"},
				"brand":           adminsettingshandlers.BrandForm{Name: "Autumn", Appearance: "dark", Theme: "plum", Corners: "rounded", Font: "system-ui", BackgroundFit: "cover", CustomCSS: ".auth-card { border-width: 2px; }", SupportEmail: "help@autumn.example"},
				"brandThemes":     renderThemes,
				"appearanceTheme": renderThemes[1],
				"clientsNote":     "1 client uses this brand.",
				"callerCan":       api.BrandCallerCanResponse{ChangeContent: changeContent},
			}
		}

		// manage-branding editing: editable form + uploads + Make default, NO footer/support/customCss fields.
		brandMgr := renderPageWithScope(t, renderer, "/admin/settings/branding/4/edit", "/layouts/menu_layout.html", "/admin_settings_branding_brand.html",
			editBind(false), nil, "openid authserver:manage-branding", "en", settings)
		assert.Contains(t, brandMgr, `id="btnSave"`)
		assert.Contains(t, brandMgr, `id="btnMakeDefault"`)
		assert.Contains(t, brandMgr, `brand-assets.js`)
		assert.Contains(t, brandMgr, `brand-palette.js`)
		assert.NotContains(t, brandMgr, `brand-footer-languages.js`)
		assert.NotContains(t, brandMgr, `id="customCss"`)
		assert.NotContains(t, brandMgr, `id="supportEmail"`)
		assert.NotContains(t, brandMgr, `id="footerLinks-0-label"`)

		// authserver:manage with callerCan.changeContent false: both must agree -> no content fields.
		manageBlocked := renderPageWithScope(t, renderer, "/admin/settings/branding/4/edit", "/layouts/menu_layout.html", "/admin_settings_branding_brand.html",
			editBind(false), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, manageBlocked, `id="btnSave"`)
		assert.NotContains(t, manageBlocked, `id="customCss"`)

		// authserver:manage with callerCan.changeContent true: all content fields drawn.
		fullAdmin := renderPageWithScope(t, renderer, "/admin/settings/branding/4/edit", "/layouts/menu_layout.html", "/admin_settings_branding_brand.html",
			editBind(true), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, `id="customCss"`)
		assert.Contains(t, fullAdmin, `id="supportEmail"`)
		assert.Contains(t, fullAdmin, `id="footerLinks-0-label"`)
		assert.Contains(t, fullAdmin, `brand-footer-languages.js`)

		// read-settings editing: read-only, no form/uploads/remove/palette-check/make-default.
		reader := renderPageWithScope(t, renderer, "/admin/settings/branding/4/edit", "/layouts/menu_layout.html", "/admin_settings_branding_brand.html",
			editBind(false), nil, "openid authserver:read-settings", "en", settings)
		assert.NotContains(t, reader, `<form`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="btnMakeDefault"`)
		assert.NotContains(t, reader, `data-brand-asset-upload`)
		assert.NotContains(t, reader, `data-brand-asset-remove`)
		assert.NotContains(t, reader, `data-palette-check-url`)
		assert.NotContains(t, reader, `brand-assets.js`)
		assert.NotContains(t, reader, `brand-palette.js`)
		assert.NotContains(t, reader, `brand-footer-languages.js`)
		assert.Contains(t, reader, `brand-preview.js`)
		assert.Contains(t, reader, "Samples of pages in this brand.")
		assert.NotContains(t, reader, "The brand changes only when you save.")

		// New brand as manage-branding: no content fields.
		newBind := func() map[string]interface{} {
			return map[string]interface{}{
				"isNew":           true,
				"brand":           adminsettingshandlers.BrandForm{Appearance: "auto", Theme: "blueberry", Corners: "rounded", Font: "system-ui", BackgroundFit: "cover"},
				"brandThemes":     renderThemes,
				"appearanceTheme": renderThemes[0],
			}
		}
		newBrandMgr := renderPageWithScope(t, renderer, "/admin/settings/branding/new", "/layouts/menu_layout.html", "/admin_settings_branding_brand.html",
			newBind(), nil, "openid authserver:manage-branding", "en", settings)
		assert.Contains(t, newBrandMgr, `id="btnCreate"`)
		assert.NotContains(t, newBrandMgr, `id="customCss"`)
		assert.NotContains(t, newBrandMgr, `id="supportEmail"`)
		assert.NotContains(t, newBrandMgr, `id="footerLinks-0-label"`)
		assert.NotContains(t, newBrandMgr, `brand-footer-languages.js`)

		newFullAdmin := renderPageWithScope(t, renderer, "/admin/settings/branding/new", "/layouts/menu_layout.html", "/admin_settings_branding_brand.html",
			newBind(), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, newFullAdmin, `id="customCss"`)
		assert.Contains(t, newFullAdmin, `id="supportEmail"`)
		assert.Contains(t, newFullAdmin, `id="footerLinks-0-label"`)
	})

	t.Run("Email gates Save on full-administrator and Send test email tab on settings.write", func(t *testing.T) {
		emailBind := func() map[string]interface{} {
			return map[string]interface{}{
				"settings": adminsettingshandlers.SettingsEmailGet{
					SMTPEnabled:     true,
					SMTPHost:        "smtp.acme.test",
					SMTPPort:        587,
					SMTPEncryption:  "starttls",
					SMTPUsername:    "mailer",
					HasSMTPPassword: true,
					SMTPFromName:    "Acme",
					SMTPFromEmail:   "noreply@acme.test",
				},
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/settings/email", "/layouts/menu_layout.html", "/admin_settings_email.html",
			emailBind(), nil, "openid authserver:read-settings", "en", settings)
		assert.Contains(t, reader, `<bdi dir="ltr">smtp.acme.test</bdi>`)
		assert.NotContains(t, reader, `<form`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `admin-settings-email.js`)
		assert.NotContains(t, reader, `/admin/settings/email/send-test-email`)
		assert.Contains(t, reader, `/admin/settings/email/templates`)

		settingsMgr := renderPageWithScope(t, renderer, "/admin/settings/email", "/layouts/menu_layout.html", "/admin_settings_email.html",
			emailBind(), nil, "openid authserver:manage-settings", "en", settings)
		assert.NotContains(t, settingsMgr, `id="btnSave"`, "email Save requires full-administrator, not settings.write")
		assert.Contains(t, settingsMgr, `/admin/settings/email/send-test-email`, "test email tab opens for settings.write")

		fullAdmin := renderPageWithScope(t, renderer, "/admin/settings/email", "/layouts/menu_layout.html", "/admin_settings_email.html",
			emailBind(), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, `id="btnSave"`)
		assert.Contains(t, fullAdmin, `/admin/settings/email/send-test-email`)
		assert.Contains(t, fullAdmin, `admin-settings-email.js`)
	})

	t.Run("Email template editor gates Save, Reset and Send test email on full-administrator while keeping preview for readers", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"email":            "welcome",
				"known":            true,
				"language":         "en",
				"languages":        []adminsettingshandlers.EmailTemplateLanguage{{Tag: "en", Name: "English", Status: "invalid", Current: true}},
				"hasButton":        true,
				"form":             adminsettingshandlers.EmailTemplateText{Subject: "Welcome", ButtonLabel: "Open", Body: "Hello"},
				"saved":            adminsettingshandlers.EmailTemplateText{Subject: "Welcome", ButtonLabel: "Open", Body: "Hello"},
				"edited":           true,
				"invalid":          true,
				"problems":         []api.EmailTemplateProblemResponse{{Field: "body", Message: "Missing link."}},
				"problemIn":        map[string]bool{"body": true},
				"pagePath":         "/admin/settings/email/templates/welcome/en",
				"brands":           []adminsettingshandlers.BrandOption{{ID: 1, Name: "Default"}},
				"defaultBrandName": "Default",
				"smtpEnabled":      true,
				"testAddress":      "admin@acme.test",
			}
		}

		reader := renderPageWithScope(t, renderer, "/admin/settings/email/templates/welcome/en", "/layouts/menu_layout.html", "/admin_settings_email_template.html",
			bind(), nil, "openid authserver:manage-settings", "en", settings)
		assert.Contains(t, reader, `id="emailTemplatePreviewPanel"`)
		assert.Contains(t, reader, `email-template-preview.js`)
		assert.Contains(t, reader, `id="emailTemplateSaved"`)
		assert.Contains(t, reader, "This email as it is sent, with sample values in place of the placeholders.")
		assert.NotContains(t, reader, "It follows the form as you type")
		assert.NotContains(t, reader, "Correct the edit and save it, or reset it to the default:")
		assert.NotContains(t, reader, `email-template-editor.js`)
		assert.NotContains(t, reader, `id="btnSave"`)
		assert.NotContains(t, reader, `id="btnReset"`)
		assert.NotContains(t, reader, `id="sendTestForm"`)
		assert.NotContains(t, reader, `id="btnSendTest"`)

		fullAdmin := renderPageWithScope(t, renderer, "/admin/settings/email/templates/welcome/en", "/layouts/menu_layout.html", "/admin_settings_email_template.html",
			bind(), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, `email-template-editor.js`)
		assert.Contains(t, fullAdmin, `id="btnSave"`)
		assert.Contains(t, fullAdmin, `id="btnReset"`)
		assert.Contains(t, fullAdmin, `id="sendTestForm"`)
	})

	t.Run("Audit log settings gates Save on full-administrator", func(t *testing.T) {
		bind := func() map[string]interface{} {
			return map[string]interface{}{
				"settings": adminsettingshandlers.SettingsAuditLogsGet{
					AuditLogsInConsoleEnabled:  true,
					AuditLogsInDatabaseEnabled: true,
					AuditLogRetentionDays:      180,
				},
			}
		}

		for _, scope := range []string{"openid authserver:read-audit-log", "openid authserver:manage-settings"} {
			reader := renderPageWithScope(t, renderer, "/admin/settings/audit-logs", "/layouts/menu_layout.html", "/admin_settings_audit_logs.html",
				bind(), nil, scope, "en", settings)
			assert.Contains(t, reader, "180", scope)
			assert.NotContains(t, reader, `<form`, scope)
			assert.NotContains(t, reader, `id="btnSave"`, scope)
		}

		fullAdmin := renderPageWithScope(t, renderer, "/admin/settings/audit-logs", "/layouts/menu_layout.html", "/admin_settings_audit_logs.html",
			bind(), nil, "openid authserver:manage", "en", settings)
		assert.Contains(t, fullAdmin, `id="btnSave"`)
	})
}
