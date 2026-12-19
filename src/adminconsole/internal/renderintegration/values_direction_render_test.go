package renderintegration

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/reqctx"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/locales"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/phonecountries"
	"github.com/leodip/goiabada/core/requestid"
	"github.com/leodip/goiabada/core/timezones"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every value the console's layouts, shared partials, card pages and Account pages show or take is
// classified by its direction (#936 decisions 3 and 4): a value left to right by nature, an
// address, a URL, an identifier, a code, a key, a version, an IP address or a formatted date, reads
// left to right in a field marked dir="ltr", in a monospace element marked so, or in an inline
// <bdi dir="ltr">; free text, an app's, a client's or a brand's name, a person's name, a
// description, a document's title, a device, is shown in a <bdi> of its own, which takes the
// direction of its first strong letter; and a value in a <title>, an attribute or an option, where
// markup cannot go, is isolated by i18n.Isolate, which writes nothing in a left-to-right catalog.

// Isolate characters a right-to-left page's <title>, attributes and options wrap a value in, by
// code point.
const (
	consoleLRI = "\u2066" // LEFT-TO-RIGHT ISOLATE
	consoleFSI = "\u2068" // FIRST STRONG ISOLATE
	consolePDI = "\u2069" // POP DIRECTIONAL ISOLATE
)

// consoleValueLanguages are the languages a page's marking is checked in: every built-in one,
// Arabic read right to left among them.
func consoleValueLanguages() map[string]func(context.Context) context.Context {
	languages := map[string]func(context.Context) context.Context{}
	for _, tag := range i18n.CatalogTags() {
		languages[tag] = func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, tag) }
	}
	return languages
}

func inLanguage(tag string) func(context.Context) context.Context {
	return func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, tag) }
}

// drawConsoleValues renders page in layout, requested at path, in the language language attaches,
// with settings, signed in with claims when there are any.
func drawConsoleValues(t *testing.T, language func(context.Context) context.Context, path, layout, page string,
	bind map[string]interface{}, claims jwt.MapClaims, settings *api.PublicSettingsResponse) string {
	t.Helper()
	ctx := reqctx.WithSettings(language(context.Background()), settings)
	if claims != nil {
		ctx = reqctx.WithJWTInfo(ctx, oauthclient.JWTInfo{IDToken: &oauth.JWTToken{Claims: claims}})
	}
	req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
	w := httptest.NewRecorder()
	require.NoError(t, sharedRenderer.RenderTemplate(w, req, layout, page, bind))
	return w.Body.String()
}

func acmeSettings(brand *api.PublicBrandResponse) *api.PublicSettingsResponse {
	return &api.PublicSettingsResponse{AppName: "Acme Portal", SMTPEnabled: true, AccountDeletionEnabled: true, Brand: brand}
}

// valueMarks are how a page's values are expected: each field the opening tag of which a pattern in
// fields finds carries dir="ltr", and the page holds each of shown, written out as it must be drawn,
// and a match of each pattern in shownLike, for a value whose text differs by language.
type valueMarks struct {
	fields, shown, shownLike []string
}

var dirLTRAttr = regexp.MustCompile(`\sdir="ltr"[\s>]`)

func assertConsoleValueMarks(t *testing.T, out string, marks valueMarks) {
	t.Helper()
	for _, field := range marks.fields {
		tags := regexp.MustCompile(field).FindAllString(out, -1)
		if !assert.NotEmpty(t, tags, "no field matching %s", field) {
			continue
		}
		for _, tag := range tags {
			assert.Regexp(t, dirLTRAttr, tag, "a field taking a value left to right by nature")
		}
	}
	for _, shown := range marks.shown {
		assert.Contains(t, out, shown)
	}
	for _, like := range marks.shownLike {
		assert.Regexp(t, like, out)
	}
}

// fieldTagOf is the pattern of the opening tag of the input whose id is id.
func fieldTagOf(id string) string {
	return `<input [^>]*\bid="` + id + `"[^>]*>`
}

// hiddenIdentifierTag is the pattern of the hidden sign-in field kept for password managers.
const hiddenIdentifierTag = `<input type="text"[^>]*autocomplete="username"[^>]*\bhidden>`

var signedInAna = jwt.MapClaims{
	"sub": "a5f0c6b4-0000-4000-8000-000000000001", "email": "ana@example.com",
	"given_name": "Ana", "family_name": "Lima",
}

// Each page's values, as the page shows or takes them, in every built-in language and right to left.
func TestRender_EveryValueAConsolePageShowsOrTakesIsMarkedByItsDirection(t *testing.T) {
	started := time.Date(2026, 10, 21, 14, 5, 0, 0, time.UTC)
	termsURL := "https://auth.example.test/legal/terms/versions/2"
	for _, tc := range []struct {
		name, path, layout, page string
		bind                     map[string]interface{}
		claims                   jwt.MapClaims
		marks                    valueMarks
	}{
		{"the menu layout's header, user menu and sidebar", "/account/phone", "/layouts/menu_layout.html", "/account_phone.html",
			map[string]interface{}{"selectedPhoneCountryUniqueId": "", "phoneNumber": "", "phoneCountries": []phonecountries.PhoneCountry{}},
			signedInAna,
			valueMarks{
				shown: []string{
					`<a class="app-header-brand" href="/"><span class="app-brand-name"><bdi>Acme Portal</bdi></span></a>`,
					`<a class="sidebar-brand" href="/"><span class="app-brand-name"><bdi>Acme Portal</bdi></span></a>`,
					`<span class="user-menu-email"><bdi dir="ltr">ana@example.com</bdi></span>`,
				},
				shownLike: []string{
					`<span class="user-menu-name"><bdi>[^<]*Ana[^<]*</bdi></span>`,
					// The version and its build date, after the translated label.
					`<p class="sidebar-foot">[^<]+ <bdi dir="ltr">[^<]+</bdi></p>`,
				},
			}},
		{"the card layout", "/account/logout", "/layouts/no_menu_layout.html", "/account_logout_confirm.html",
			map[string]interface{}{}, nil,
			valueMarks{shown: []string{`<p class="auth-brand"><bdi>Acme Portal</bdi></p>`}}},
		{"the home page, signed in", "/", "/layouts/no_menu_layout.html", "/index.html",
			map[string]interface{}{"AuthServerBaseURL": "https://id.example.test", "AccountLink": "/account/profile",
				"AdminLink": "/admin/clients", "IsAuthenticated": true, "LoggedInUser": "ana@example.com", "LogoutLink": "/auth/logout"},
			nil,
			valueMarks{shown: []string{`<span><bdi dir="ltr">ana@example.com</bdi></span>`}}},
		{"the error page", "/account/profile", "/layouts/no_menu_layout.html", "/error.html",
			map[string]interface{}{"requestId": "4f1c-77aa-9e02"}, nil,
			valueMarks{shown: []string{`<code class="break-all font-mono text-ink" dir="ltr">4f1c-77aa-9e02</code>`}}},
		{"the sign-in error page, a server fault", "/auth/callback", "/layouts/no_menu_layout.html", "/sign_in_error.html",
			map[string]interface{}{"titleKey": "adminconsole.sign_in_error.session.title", "messageKey": "adminconsole.sign_in_error.session.body",
				"serverFault": true, "requestId": "4f1c-77aa-9e02"}, nil,
			valueMarks{shown: []string{`<code class="break-all font-mono text-ink" dir="ltr">4f1c-77aa-9e02</code>`}}},
		{"the profile page", "/account/profile", "/layouts/menu_layout.html", "/account_profile.html",
			map[string]interface{}{"user": &api.UserResponse{Username: "ana_lima", Website: "https://ana.example/"},
				"timezones": nil, "locales": nil, "pageLanguages": render.PageLanguageOptions()},
			nil,
			valueMarks{fields: []string{fieldTagOf("username"), fieldTagOf("website"), fieldTagOf("dateOfBirth")}}},
		{"the email page", "/account/email", "/layouts/menu_layout.html", "/account_email.html",
			map[string]interface{}{"accountEmail": "ana@example.com", "email": "ana@example.com", "emailConfirmation": "", "pendingEmail": "next@example.com"}, nil,
			valueMarks{fields: []string{hiddenIdentifierTag, fieldTagOf("email"), fieldTagOf("emailConfirmation")}}},
		{"the email verification page", "/account/email-verification", "/layouts/menu_layout.html", "/account_email_verification.html",
			map[string]interface{}{"email": "ana@example.com", "emailVerified": false, "smtpEnabled": true}, nil,
			valueMarks{
				fields: []string{fieldTagOf("verificationCode")},
				shown:  []string{`<span class="break-all font-medium"><bdi dir="ltr">ana@example.com</bdi></span>`},
			}},
		{"the email verification page, pending change", "/account/email-verification", "/layouts/menu_layout.html", "/account_email_verification.html",
			map[string]interface{}{"email": "ana@example.com", "emailVerified": true, "pendingEmail": "next@example.com", "smtpEnabled": true}, nil,
			valueMarks{
				fields: []string{fieldTagOf("verificationCode")},
				shown: []string{
					`<span class="break-all font-medium"><bdi dir="ltr">ana@example.com</bdi></span>`,
					`<span class="break-all font-medium"><bdi dir="ltr">next@example.com</bdi></span>`,
				},
			}},
		{"the phone page", "/account/phone", "/layouts/menu_layout.html", "/account_phone.html",
			map[string]interface{}{"selectedPhoneCountryUniqueId": "", "phoneNumber": "912 345 678", "phoneCountries": []phonecountries.PhoneCountry{}},
			nil,
			valueMarks{fields: []string{fieldTagOf("phoneNumber")}}},
		{"the change password page", "/account/change-password", "/layouts/menu_layout.html", "/account_change_password.html",
			map[string]interface{}{}, signedInAna,
			valueMarks{fields: []string{hiddenIdentifierTag}}},
		{"the delete page", "/account/delete", "/layouts/menu_layout.html", "/account_delete.html",
			map[string]interface{}{"otpEnabled": true, "recoveryAvailable": true}, signedInAna,
			valueMarks{fields: []string{hiddenIdentifierTag, fieldTagOf("otp"), fieldTagOf("recoveryCode")}}},
		{"the authenticator page, enrolling", "/account/otp", "/layouts/menu_layout.html", "/account_otp.html",
			map[string]interface{}{"otpEnabled": false, "base64Image": "aW1hZ2U=", "secretKey": "JBSWY3DPEHPK3PXP"}, signedInAna,
			valueMarks{
				fields: []string{hiddenIdentifierTag, fieldTagOf("otp")},
				shown:  []string{`<code class="secret-key" id="otp-secret" dir="ltr">JBSWY3DPEHPK3PXP</code>`},
			}},
		{"the authenticator page, its new recovery codes", "/account/otp", "/layouts/menu_layout.html", "/account_otp.html",
			map[string]interface{}{"otpEnabled": true, "recoveryCodes": []string{"ABCD-EFGH-1234", "WXYZ-5678-QRST"}}, signedInAna,
			valueMarks{
				fields:    []string{hiddenIdentifierTag},
				shownLike: []string{`<ol class="secret-key max-w-lg" id="recovery-codes" dir="ltr" aria-label="[^"]+">`},
			}},
		{"the recovery codes page", "/account/recovery-codes", "/layouts/menu_layout.html", "/account_recovery_codes.html",
			map[string]interface{}{"status": api.AccountRecoveryCodesResponse{Eligible: true, Total: 1, Remaining: 1}, "recoveryCodes": []string{"ABCD-EFGH-1234"}}, signedInAna,
			valueMarks{
				fields:    []string{hiddenIdentifierTag},
				shownLike: []string{`<ol class="secret-key max-w-lg" id="recovery-codes" dir="ltr" aria-label="[^"]+">`},
			}},
		{"the applications page", "/account/applications", "/layouts/menu_layout.html", "/account_applications.html",
			map[string]interface{}{"clients": []render.ConnectedClientInfo{
				{ClientID: 1, Client: "shop-app", ClientName: "Shop App", ClientDescription: "Orders and invoices (beta)",
					HasConsent: true, ConsentScope: "openid backend-svc:read-product", GrantedAt: &started},
			}},
			nil,
			valueMarks{
				shown: []string{
					`<span class="font-semibold"><bdi>Shop App</bdi></span>`,
					`<div class="row-description row-description-secondary"><bdi class="whitespace-pre-line">Orders and invoices (beta)</bdi></div>`,
					`<span class="code-hint" dir="ltr">openid</span>`,
					`<span class="code-hint" dir="ltr">backend-svc:read-product</span>`,
				},
				shownLike: []string{
					// openid's description is the page's language's sentence.
					`<li class="grid gap-0.5"><span><bdi>[^<]+</bdi></span><span class="code-hint" dir="ltr">openid</span></li>`,
					`data-label="[^"]+"><bdi dir="ltr">[^<]+</bdi></td>`,
				},
			}},
		{"the legal documents page", "/account/legal-documents", "/layouts/menu_layout.html", "/account_legal_documents.html",
			map[string]interface{}{"acceptances": []api.LegalDocumentAcceptanceResponse{
				{ID: 4, AcceptedAt: &started, LegalDocumentID: 8, ShortName: "house", Version: 1, Title: "House rules (v1)", Retired: true},
				{ID: 3, AcceptedAt: &started, LegalDocumentID: 7, ShortName: "terms", Version: 2, Title: "Terms of Service (2025)", URL: &termsURL},
			}},
			nil,
			valueMarks{
				shown: []string{
					`<a class="text-link" href="` + termsURL + `"><bdi>Terms of Service (2025)</bdi></a>`,
					`<span class="font-semibold"><bdi>House rules (v1)</bdi></span>`,
				},
				shownLike: []string{`<td class="sm:whitespace-nowrap" data-label="[^"]+"><bdi dir="ltr">[^<]+</bdi></td>`},
			}},
		{"the sessions page", "/account/sessions", "/layouts/menu_layout.html", "/account_user_sessions.html",
			map[string]interface{}{
				"sessions": []render.SessionInfo{{
					UserSessionID: 1, Started: &started, LastAccessed: &started, IPAddress: "203.0.113.7",
					DeviceName: "Chrome 120", DeviceType: "Desktop", DeviceOS: "Linux", UserAgent: "Mozilla/5.0",
					ClientNames: []render.ClientName{{Name: "Shop App"}},
				}},
				"rememberedBrowsers": []render.RememberedBrowserInfo{{
					ManagementID: "0123456789abcdef0123456789abcdef",
					BrowserName:  "Chrome 131",
					BrowserOS:    "macOS",
					CreatedAt:    started,
					LastUsedAt:   &started,
					ExpiresAt:    started.Add(24 * time.Hour),
				}},
			},
			nil,
			valueMarks{
				shown: []string{
					`<li><bdi>Shop App</bdi></li>`,
					`<bdi>Chrome 131</bdi>`,
					`<span class="cell-secondary"><bdi>macOS</bdi></span>`,
				},
				shownLike: []string{
					`<bdi(?: dir="rtl")?>[^<]*Chrome 120[^<]*Linux[^<]*</bdi>`,
					`<td class="cell-mono" data-label="[^"]+"><bdi dir="ltr">203.0.113.7</bdi></td>`,
					`<td data-label="[^"]+"><bdi dir="ltr">[^<]+</bdi><span class="cell-secondary cell-since">`,
					`<td class="sm:whitespace-nowrap" data-label="[^"]+"><bdi dir="ltr">[^<]+</bdi></td>`,
				},
			}},
	} {
		for language, attach := range consoleValueLanguages() {
			t.Run(tc.name+" "+language, func(t *testing.T) {
				out := drawConsoleValues(t, attach, tc.path, tc.layout, tc.page, tc.bind, tc.claims, acmeSettings(nil))
				assertConsoleValueMarks(t, out, tc.marks)
			})
		}
	}
}

// The settings unavailable page, parsed alone, shows the request id left to right.
func TestRender_SettingsUnavailableShowsTheRequestIdLeftToRight(t *testing.T) {
	for language, attach := range consoleValueLanguages() {
		t.Run(language, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(requestid.NewContext(attach(req.Context()), "4f1c-77aa-9e02"))
			w := httptest.NewRecorder()
			sharedRenderer.SettingsUnavailable(w, req,
				"adminconsole.error.settings_unavailable_title", "adminconsole.error.settings_unavailable")
			assert.Contains(t, w.Body.String(), `<code class="break-all font-mono text-ink" dir="ltr">4f1c-77aa-9e02</code>`)
		})
	}
}

// The brand's footer shows its links' labels as free text, and its support address and number left
// to right, on a card page and on an Account page.
func TestRender_TheConsolesFooterValuesAreMarkedByTheirDirection(t *testing.T) {
	brand := footerBrand(footerLinks[1:2], "help@acme.example", "", "+442079460958")
	for _, p := range []consolePage{homeConsolePage, accountConsolePage} {
		for language, attach := range consoleValueLanguages() {
			t.Run(p.name+" "+language, func(t *testing.T) {
				out := drawConsoleValues(t, attach, p.path, p.layout, p.page, p.bind(), nil, acmeSettings(brand))
				assertConsoleValueMarks(t, out, valueMarks{shown: []string{
					`<a class="brand-footer-link" href="https://status.acme.example/" target="_blank" rel="noopener noreferrer"><bdi>Status</bdi><span class="sr-only">`,
					`<a class="brand-footer-link" href="mailto:help@acme.example"><bdi dir="ltr">help@acme.example</bdi></a>`,
					`<a class="brand-footer-link" href="tel:&#43;442079460958"><bdi dir="ltr">&#43;442079460958</bdi></a>`,
				}})
			})
		}
	}
}

// What every page of one record opens with, in the shared headers: the record's identifier, a
// user's email and a legal document's public address in its heading read left to right, and a
// document's title is free text.
func TestRender_TheRecordHeadersMarkTheirValuesByTheirDirection(t *testing.T) {
	for _, tc := range []struct {
		name, page string
		bind       map[string]interface{}
		shown      []string
	}{
		{"a client", "/admin_clients_logo.html", map[string]interface{}{"client": api.ClientResponse{ID: 7, ClientIdentifier: "web-app"}},
			[]string{`<h1 class="page-title" id="page-title"><bdi dir="ltr">web-app</bdi></h1>`}},
		{"a group", "/admin_groups_attributes.html", map[string]interface{}{"groupId": int64(2), "groupIdentifier": "site-admins",
			"attributes": []api.GroupAttributeResponse{}},
			[]string{`<h1 class="page-title" id="page-title"><bdi dir="ltr">site-admins</bdi></h1>`}},
		{"a resource", "/admin_resources_permissions.html", map[string]interface{}{"resourceId": 2, "resourceIdentifier": "backend-svc",
			"entries": []struct {
				ID          int64
				Identifier  string
				Description string
				BuiltIn     bool
			}{}},
			[]string{`<h1 class="page-title" id="page-title"><bdi dir="ltr">backend-svc</bdi></h1>`}},
		{"a user", "/admin_users_phone.html", phoneBind(), nil},
		{"a legal document", "/admin_legal_documents_versions.html", map[string]interface{}{
			"doc": legalDocumentAt(7, "terms-of-use", "must_accept", "Terms of Service (2025)", 2), "versions": []api.LegalDocumentVersionSummaryResponse{}},
			[]string{
				`<h1 class="page-title" id="page-title"><bdi>Terms of Service (2025)</bdi></h1>`,
				`<span class="code-hint" dir="ltr">/legal/terms-of-use</span>`,
			}},
	} {
		if tc.name == "a user" {
			tc.bind["user"] = &api.UserResponse{ID: 7, Email: "ana@example.com"}
			tc.shown = []string{`<h1 class="page-title" id="page-title"><bdi dir="ltr">ana@example.com</bdi></h1>`}
		}
		for language, attach := range consoleValueLanguages() {
			t.Run(tc.name+" "+language, func(t *testing.T) {
				out := drawConsoleValues(t, attach, "/admin", "/layouts/menu_layout.html", tc.page, tc.bind, nil, acmeSettings(nil))
				assertConsoleValueMarks(t, out, valueMarks{shown: tc.shown})
			})
		}
	}
}

// The brand editor's sample of a sign-in page shows the app's name as free text and its sample
// address left to right, as the sign-in page does.
func TestRender_TheBrandSampleMarksItsValuesByTheirDirection(t *testing.T) {
	for language, attach := range consoleValueLanguages() {
		t.Run(language, func(t *testing.T) {
			out := drawConsoleValues(t, attach, "/admin/settings/branding/new", "/layouts/menu_layout.html", "/admin_settings_branding_brand.html",
				map[string]interface{}{"isNew": true, "brandThemes": renderThemes, "appearanceTheme": renderThemes[0]}, nil, acmeSettings(nil))
			assert.Equal(t, 2, strings.Count(out, `<p class="auth-brand"><bdi>Acme Portal</bdi></p>`), "the light and the dark sample")
			assert.Equal(t, 2, strings.Count(out, `<span class="control" dir="ltr">alex@example.com</span>`))
			assert.Equal(t, 2, strings.Count(out, `<span class="control brand-sample-focus" dir="ltr">alex@example.com</span>`))
		})
	}
}

// consoleCardAndAccountPages are the pages this classification covers that the console draws in a
// layout: every template but the admin pages, the layouts and the partials, and the settings
// unavailable page, which is parsed alone and names no application.
func consoleCardAndAccountPages(t *testing.T) []string {
	t.Helper()
	entries, err := fs.ReadDir(web.TemplateFS(), ".")
	require.NoError(t, err)
	var pages []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || path.Ext(name) != ".html" || strings.HasPrefix(name, "admin_") || name == "settings_unavailable.html" {
			continue
		}
		pages = append(pages, "/"+name)
	}
	require.NotEmpty(t, pages, "the walk reached no page")
	return pages
}

// titleBinds are what a page needs bound to draw at all.
var titleBinds = map[string]map[string]interface{}{
	"/verify.html":        {"verificationReason": "adminconsole.step_up.fresh"},
	"/sign_in_error.html": {"titleKey": "adminconsole.sign_in_error.session.title", "messageKey": "adminconsole.sign_in_error.session.body"},
	"/account_profile.html": {"user": &api.UserResponse{}, "locales": []locales.Locale{},
		"pageLanguages": render.PageLanguageOptions()},
	"/account_address.html": {"address": map[string]interface{}{"AddressCountry": ""}},
}

func layoutOf(page string) string {
	switch page {
	case "/index.html", "/error.html", "/not_found.html", "/method_not_allowed.html", "/unauthorized.html", "/sign_in_error.html", "/verify.html",
		"/account_deleted.html", "/account_logout_confirm.html", "/account_logout_form_post.html":
		return "/layouts/no_menu_layout.html"
	}
	return "/layouts/menu_layout.html"
}

// Every card and Account page's <title> ends with the app's name, isolated in a right-to-left page
// so a name like "Acme Portal!" keeps its punctuation at its own end, and written as it is in every
// built-in language but Arabic, which isolates it too. A name in a right-to-left script is isolated
// by its first strong letter.
func TestRender_EveryConsolePagesTitleIsolatesTheAppsName(t *testing.T) {
	draw := func(t *testing.T, language func(context.Context) context.Context, appName, page string) string {
		t.Helper()
		bind := map[string]interface{}{}
		for k, v := range titleBinds[page] {
			bind[k] = v
		}
		return drawConsoleValues(t, language, "/", layoutOf(page), page, bind, nil, &api.PublicSettingsResponse{AppName: appName})
	}
	for _, page := range consoleCardAndAccountPages(t) {
		t.Run(page, func(t *testing.T) {
			assert.Regexp(t, "<title>[^<]* – "+consoleFSI+"متجر"+consolePDI+"</title>",
				draw(t, inLanguage("ar"), "متجر", page))
			for _, tag := range i18n.CatalogTags() {
				if tag == "ar" { // read right to left, so the name is isolated
					assert.Regexp(t, "<title>[^<]* – "+consoleLRI+`Acme Portal!`+consolePDI+"</title>",
						draw(t, inLanguage(tag), "Acme Portal!", page), tag)
					continue
				}
				assert.Regexp(t, "<title>[^<"+consoleLRI+consoleFSI+consolePDI+"]* – Acme Portal!</title>",
					draw(t, inLanguage(tag), "Acme Portal!", page), tag)
			}
		})
	}
}

// A logo standing in for the app's name says the name in its alt, isolated in a right-to-left page
// and as it is in a left-to-right one, on a card and in the header's link to home.
func TestRender_TheConsolesLogoAltIsolatesTheAppsName(t *testing.T) {
	brand := kitBrand("light")
	brand.HideAppName = true
	for _, p := range []consolePage{homeConsolePage, accountConsolePage} {
		t.Run(p.name, func(t *testing.T) {
			settings := acmeSettings(brand)
			settings.AppName = "Acme Portal!"
			rtl := drawConsoleValues(t, inLanguage("ar"), p.path, p.layout, p.page, p.bind(), nil, settings)
			assert.Contains(t, rtl, `alt="`+consoleLRI+`Acme Portal!`+consolePDI+`"`)
			assert.NotContains(t, rtl, `alt="Acme Portal!"`)
			ltr := drawConsoleValues(t, inLanguage("en"), p.path, p.layout, p.page, p.bind(), nil, settings)
			assert.Contains(t, ltr, `alt="Acme Portal!"`)
		})
	}
}

// A select's options cannot hold markup, so a language's tag, a calling code and a zone's id are
// isolated in them: "(+55)" keeps its plus sign before the digits in a right-to-left page, and in
// every built-in language the option reads as it did.
func TestRender_TheProfileAndPhoneOptionsIsolateTheirIdentifiers(t *testing.T) {
	brazil := phonecountries.PhoneCountry{UniqueID: "BRA_0", Alpha2: "BR", CallingCode: "+55", Name: "Brazil", Emoji: "🇧🇷"}
	phone := func(t *testing.T, language func(context.Context) context.Context) string {
		return drawConsoleValues(t, language, "/account/phone", "/layouts/menu_layout.html", "/account_phone.html",
			map[string]interface{}{"selectedPhoneCountryUniqueId": "", "phoneNumber": "", "phoneCountries": []phonecountries.PhoneCountry{brazil}},
			nil, acmeSettings(nil))
	}
	profile := func(t *testing.T, language func(context.Context) context.Context) string {
		return drawConsoleValues(t, language, "/account/profile", "/layouts/menu_layout.html", "/account_profile.html",
			map[string]interface{}{"user": &api.UserResponse{}, "locales": []locales.Locale{{ID: "pt-BR", Name: "Portuguese (Brazil)"}},
				"timezones":     []timezones.Zone{{CountryCode: "BR", Name: "America/Sao_Paulo", CountryName: "Brazil"}},
				"pageLanguages": render.PageLanguageOptions()},
			nil, acmeSettings(nil))
	}

	rtl := phone(t, inLanguage("ar"))
	assert.Contains(t, rtl, `(`+consoleLRI+`&#43;55`+consolePDI+`)</option>`)
	assert.Contains(t, phone(t, inLanguage("en")), `🇧🇷 - Brazil (&#43;55)</option>`)

	rtlProfile := profile(t, inLanguage("ar"))
	assert.Contains(t, rtlProfile, `<option value="pt-BR">`+consoleLRI+`pt-BR`+consolePDI+` – `)
	assert.Contains(t, rtlProfile, `<option value="de">`+consoleLRI+`de`+consolePDI+` – `, "a page language's tag")
	assert.Contains(t, rtlProfile, ` - `+consoleLRI+`America/Sao_Paulo`+consolePDI+`</option>`)
	ltrProfile := profile(t, inLanguage("en"))
	assert.Contains(t, ltrProfile, `>Brazil - America/Sao_Paulo</option>`)
	assert.Contains(t, ltrProfile, `<option value="pt-BR">pt-BR – `)
	assert.Contains(t, ltrProfile, `<option value="de">de – `)
	assert.NotContains(t, ltrProfile, consoleLRI)
}

// The sessions page's device tooltip holds the raw user agent, isolated in a right-to-left page,
// and its device cell isolates raw browser and OS names around the localized Arabic category.
func TestRender_TheSessionsTooltipIsolatesTheUserAgent(t *testing.T) {
	bind := func() map[string]interface{} {
		return map[string]interface{}{"sessions": []render.SessionInfo{{
			UserSessionID: 1, DeviceName: "Chrome 120", DeviceType: "Desktop", DeviceOS: "Linux (x64)",
			UserAgent: "Mozilla/5.0 (X11)",
		}}}
	}
	rtl := drawConsoleValues(t, inLanguage("ar"), "/account/sessions", "/layouts/menu_layout.html", "/account_user_sessions.html", bind(), nil, acmeSettings(nil))
	assert.Contains(t, rtl, `title="`+consoleLRI+`Mozilla/5.0 (X11)`+consolePDI+`"`)
	assert.Contains(t, rtl, `<bdi dir="rtl">`+consoleLRI+`Chrome 120`+consolePDI+` سطح المكتب `+consoleLRI+`Linux (x64)`+consolePDI+`</bdi>`)
	ltr := drawConsoleValues(t, inLanguage("en"), "/account/sessions", "/layouts/menu_layout.html", "/account_user_sessions.html", bind(), nil, acmeSettings(nil))
	assert.Contains(t, ltr, `title="Mozilla/5.0 (X11)"`)
	assert.Contains(t, ltr, `<bdi>Chrome 120 Desktop Linux (x64)</bdi>`)
	assert.NotContains(t, ltr, consoleLRI)
}
