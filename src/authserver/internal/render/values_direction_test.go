package render

import (
	"context"
	"html/template"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
)

// Every value an auth server page shows or takes is classified by its direction (#936 decisions 3
// and 4): a value left to right by nature, an address, a URL, a code, a key, a scope, an id or a
// date, reads left to right in a field marked dir="ltr", in a monospace element marked so, or in an
// inline <bdi dir="ltr">; free text, an app's, a client's or a brand's name, a description, a
// document's title, is shown in a <bdi> of its own, which takes the direction of its first strong
// letter; and a value in a <title> or an attribute, where markup cannot go, is isolated by
// i18n.Isolate, which writes nothing in a left-to-right catalog.

// Isolate characters a right-to-left page's <title> and attributes wrap a value in, by code point.
const (
	lri = "\u2066" // LEFT-TO-RIGHT ISOLATE
	fsi = "\u2068" // FIRST STRONG ISOLATE
	pdi = "\u2069" // POP DIRECTIONAL ISOLATE
)

// inArabic asks for Arabic, read right to left, as ui_locales asks for it.
func inArabic(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, "ar") }

// valueLanguages are the languages a page's marking is checked in: every built-in one, Arabic read
// right to left among them.
func valueLanguages() map[string]func(context.Context) context.Context {
	languages := map[string]func(context.Context) context.Context{}
	for _, tag := range i18n.CatalogTags() {
		languages[tag] = func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, tag) }
	}
	return languages
}

// drawValuesPage renders page in layout, in the language language attaches, for the app named
// appName, in the default brand brands reads (none when nil).
func drawValuesPage(t *testing.T, language func(context.Context) context.Context, appName, layout, page string,
	bind map[string]interface{}, brands *defaultBrandStub) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req = req.WithContext(language(reqctx.WithSettings(req.Context(), &record.Settings{AppName: appName})))
	var reader PageBrandReader
	if brands != nil {
		reader = brands
	}
	buf, err := New(web.TemplateFS(), web.StaticFS(), reader).RenderTemplateToBuffer(req, layout, page, bind)
	require.NoError(t, err)
	return buf.String()
}

// valueMark is how one value is expected on a page: the element selector finds holds text, unless
// text is translatedText, and carries dir, or no dir at all when dir is empty.
type valueMark struct {
	selector, dir, text string
}

// translatedText stands for the text of a sentence in the page's language, which differs by language.
const translatedText = "(translated)"

func assertValueMarks(t *testing.T, html string, marks []valueMark) {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	for _, mark := range marks {
		found := doc.Find(mark.selector)
		if !assert.Equal(t, 1, found.Length(), "one element for %s", mark.selector) {
			continue
		}
		dir, hasDir := found.Attr("dir")
		if mark.dir == "" {
			assert.False(t, hasDir, "%s carries no dir, so it takes the direction of its first strong letter", mark.selector)
		} else {
			assert.Equal(t, mark.dir, dir, "the dir of %s", mark.selector)
		}
		if mark.text != translatedText {
			assert.Equal(t, mark.text, strings.TrimSpace(found.Text()), "the text of %s", mark.selector)
		}
	}
}

// A shop app's client section, as the sign-in and code pages show it under the app's name.
var layoutClientSection = map[string]interface{}{
	"layoutShowClientSection": true,
	"layoutClientName":        "Shop App",
	"layoutClientDescription": "Orders and invoices (beta)",
	"layoutClientWebsiteUrl":  "https://shop.example/",
}

func withBind(base map[string]interface{}, more map[string]interface{}) map[string]interface{} {
	bind := map[string]interface{}{}
	for k, v := range base {
		bind[k] = v
	}
	for k, v := range more {
		bind[k] = v
	}
	return bind
}

const accountAddress = "ana@example.com"

// Each page's values, as the page shows or takes them, in every built-in language, Arabic right to
// left among them.
func TestRender_EveryValueAPageShowsOrTakesIsMarkedByItsDirection(t *testing.T) {
	for _, tc := range []struct {
		name, layout, page string
		bind               map[string]interface{}
		marks              []valueMark
	}{
		{"the sign-in page", "/layouts/auth_layout.html", "/auth_pwd.html",
			withBind(layoutClientSection, map[string]interface{}{"email": accountAddress}),
			[]valueMark{
				{`input#email[type="email"]`, "ltr", ""},
				{"p.auth-brand > bdi", "", "Acme Portal"},
				{"p.auth-client-name > bdi", "", "Shop App"},
				{"p.auth-client-description > bdi", "", "Orders and invoices (beta)"},
				{".auth-client a > bdi", "ltr", "https://shop.example/"},
			}},
		{"the one-time code page", "/layouts/auth_layout.html", "/auth_otp.html",
			withBind(layoutClientSection, nil),
			[]valueMark{
				{`input#otp[autocomplete="one-time-code"]`, "ltr", ""},
				{"p.auth-client-name > bdi", "", "Shop App"},
				{".auth-client a > bdi", "ltr", "https://shop.example/"},
			}},
		{"the authenticator setup page", "/layouts/auth_layout.html", "/auth_otp_enrollment.html",
			map[string]interface{}{"secretKey": "JBSWY3DPEHPK3PXP"},
			[]valueMark{
				{`input#otp[autocomplete="one-time-code"]`, "ltr", ""},
				{"code#otp-secret", "ltr", "JBSWY3DPEHPK3PXP"},
			}},
		{"the recovery code page", "/layouts/auth_layout.html", "/auth_otp_recovery_code.html",
			map[string]interface{}{},
			[]valueMark{{"input#recoveryCode", "ltr", ""}}},
		{"the new recovery codes page", "/layouts/auth_layout.html", "/auth_recovery_codes.html",
			map[string]interface{}{"recoveryCodes": []string{"ABCD-EFGH-1234", "WXYZ-5678-QRST"}},
			[]valueMark{{"ol#recovery-codes", "ltr", "ABCD-EFGH-1234\nWXYZ-5678-QRST"}}},
		{"the registration page", "/layouts/auth_layout.html", "/account_register.html",
			map[string]interface{}{"email": accountAddress, "legalDocuments": []map[string]interface{}{
				{"ShortName": "terms", "Title": "Terms of Service (2025)"},
			}},
			[]valueMark{
				{`input#email[type="email"]`, "ltr", ""},
				{"ul.legal-links a > bdi", "", "Terms of Service (2025)"},
			}},
		{"the activation page", "/layouts/auth_layout.html", "/account_activate_password.html",
			map[string]interface{}{"email": accountAddress},
			[]valueMark{
				{"code.auth-address", "ltr", accountAddress},
				{`input[type="email"][hidden]`, "ltr", ""},
			}},
		{"the activation result page", "/layouts/auth_layout.html", "/account_register_activation_result.html",
			map[string]interface{}{"email": accountAddress},
			[]valueMark{{"code.auth-address", "ltr", accountAddress}}},
		{"the activation result page, back to the app", "/layouts/auth_layout.html", "/account_register_activation_result.html",
			map[string]interface{}{"email": accountAddress, "returnToApp": true},
			[]valueMark{{"code.auth-address", "ltr", accountAddress}}},
		{"the check your email page", "/layouts/auth_layout.html", "/account_register_check_email.html",
			map[string]interface{}{"email": accountAddress},
			[]valueMark{{"code.auth-address", "ltr", accountAddress}}},
		{"the registered page", "/layouts/auth_layout.html", "/account_register_success.html",
			map[string]interface{}{"email": accountAddress},
			[]valueMark{{"code.auth-address", "ltr", accountAddress}}},
		{"the forgot password page", "/layouts/auth_layout.html", "/forgot_password.html",
			map[string]interface{}{"email": accountAddress},
			[]valueMark{{`input#email[type="email"]`, "ltr", ""}}},
		{"the link sent page", "/layouts/auth_layout.html", "/forgot_password.html",
			map[string]interface{}{"email": accountAddress, "linkSent": true},
			[]valueMark{{"code.auth-address", "ltr", accountAddress}}},
		{"the reset password page", "/layouts/auth_layout.html", "/reset_password.html",
			map[string]interface{}{"email": accountAddress},
			[]valueMark{
				{"code.auth-address", "ltr", accountAddress},
				{`input[autocomplete="username"][hidden]`, "ltr", ""},
			}},
		{"the password reset page", "/layouts/auth_layout.html", "/reset_password.html",
			map[string]interface{}{"email": accountAddress, "passwordReset": true},
			[]valueMark{{"code.auth-address", "ltr", accountAddress}}},
		{"the password reset page, back to the app", "/layouts/auth_layout.html", "/reset_password.html",
			map[string]interface{}{"email": accountAddress, "passwordReset": true, "returnToApp": true},
			[]valueMark{{"code.auth-address", "ltr", accountAddress}}},
		{"the consent page", "/layouts/auth_layout.html", "/consent.html",
			map[string]interface{}{
				"showClientSection": true,
				"clientName":        "Shop App",
				"clientDescription": "Orders and invoices (beta)",
				"clientWebsiteUrl":  "https://shop.example/",
				"scopes": []map[string]interface{}{
					{"Scope": "openid", "Description": "Verify your identity"},
					{"Scope": "backend-svc:read-product", "Description": "Read products"},
				},
			},
			[]valueMark{
				{"p.auth-client-name > bdi", "", "Shop App"},
				{"p.auth-client-description > bdi", "", "Orders and invoices (beta)"},
				{".auth-client a > bdi", "ltr", "https://shop.example/"},
				{`label[for="consent0"] .code-hint`, "ltr", "openid"},
				{`label[for="consent1"] .code-hint`, "ltr", "backend-svc:read-product"},
			}},
		{"the legal acceptance page", "/layouts/auth_layout.html", "/legal_acceptance.html",
			map[string]interface{}{"clientName": "Shop App", "documents": []map[string]interface{}{
				{"VersionID": 31, "ShortName": "terms", "Title": "Terms of Service (2025)", "VersionNumber": 3, "Ticked": false},
			}},
			[]valueMark{
				{".choice-label a > bdi", "", "Terms of Service (2025)"},
				// A version's label is a sentence in the page's language, which the label follows.
				{".check-row .code-hint", "auto", translatedText},
			}},
		{"the redirect blocked page", "/layouts/no_menu_layout.html", "/auth_redirect_blocked.html",
			map[string]interface{}{"clientName": "Shop App", "destination": "https://evil.example/callback?x=1"},
			[]valueMark{
				{"p.auth-client-name > bdi", "", "Shop App"},
				{"code.auth-address", "ltr", "https://evil.example/callback?x=1"},
			}},
		{"the error page", "/layouts/no_menu_layout.html", "/error.html",
			map[string]interface{}{"requestId": "4f1c-77aa-9e02"},
			[]valueMark{{"code", "ltr", "4f1c-77aa-9e02"}}},
		{"a legal document", "/layouts/no_menu_layout.html", "/legal_document.html",
			map[string]interface{}{
				"shortName": "terms", "documentTitle": "Terms of Service (2025)", "documentHTML": template.HTML("<p>Read me.</p>"),
				"versionNumber": 2, "publishedAt": "2025-03-14", "isCurrent": true,
			},
			[]valueMark{
				{"h1.auth-title > bdi", "", "Terms of Service (2025)"},
				{"time", "ltr", "2025-03-14"},
				// The document's text, blocks in any script, takes the direction its first strong
				// letter gives it.
				{".legal-text", "auto", "Read me."},
			}},
	} {
		for language, attach := range valueLanguages() {
			t.Run(tc.name+" "+language, func(t *testing.T) {
				assertValueMarks(t, drawValuesPage(t, attach, "Acme Portal", tc.layout, tc.page, tc.bind, nil), tc.marks)
			})
		}
	}
}

// The brand's footer shows its links' labels as free text, and its support address and number left
// to right, in both layouts.
func TestRender_TheFootersValuesAreMarkedByTheirDirection(t *testing.T) {
	brands := &defaultBrandStub{brand: footerBrand(threeLinks[1:2], "help@acme.example", "", "+442079460958")}
	for _, layout := range cardLayouts {
		for language, attach := range valueLanguages() {
			t.Run(layout.layout+" "+language, func(t *testing.T) {
				assertValueMarks(t, drawValuesPage(t, attach, "Acme Portal", layout.layout, layout.page, map[string]interface{}{}, brands),
					[]valueMark{
						{"footer ul a > bdi", "", "Status"},
						{`footer a[href^="mailto:"] > bdi`, "ltr", "help@acme.example"},
						{`footer a[href^="tel:"] > bdi`, "ltr", "+442079460958"},
					})
			})
		}
	}
}

// pageTemplates are the pages the auth server draws in a layout: every template but the layouts and
// form_post.html, which is parsed alone.
func pageTemplates(t *testing.T) []string {
	t.Helper()
	entries, err := fs.ReadDir(web.TemplateFS(), ".")
	require.NoError(t, err)
	var pages []string
	for _, entry := range entries {
		if entry.IsDir() || path.Ext(entry.Name()) != ".html" || entry.Name() == "form_post.html" {
			continue
		}
		pages = append(pages, "/"+entry.Name())
	}
	require.NotEmpty(t, pages, "the walk reached no page")
	return pages
}

// Every page's <title> ends with the app's name, isolated in a right-to-left page so a name like
// "Acme Portal!" keeps its punctuation at its own end, and written as it is in every built-in
// language but Arabic, which isolates it too. A name in a right-to-left script is isolated by its
// first strong letter.
func TestRender_EveryPagesTitleIsolatesTheAppsName(t *testing.T) {
	// A legal document's page is always given its title, which its <title> names first.
	bind := map[string]interface{}{"documentTitle": "Terms"}
	for _, page := range pageTemplates(t) {
		t.Run(page, func(t *testing.T) {
			arabic := drawValuesPage(t, inArabic, "متجر", "/layouts/no_menu_layout.html", page, bind, nil)
			assert.Regexp(t, "<title>[^<]* – "+fsi+"متجر"+pdi+"</title>", arabic)
			for _, tag := range i18n.CatalogTags() {
				drawn := drawValuesPage(t, func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, tag) },
					"Acme Portal!", "/layouts/no_menu_layout.html", page, bind, nil)
				if tag == "ar" {
					assert.Regexp(t, "<title>[^<]* – "+lri+`Acme Portal!`+pdi+"</title>", drawn, tag)
					continue
				}
				assert.Regexp(t, "<title>[^<"+lri+fsi+pdi+"]* – Acme Portal!</title>", drawn, tag)
			}
		})
	}
}

// A legal document's <title> isolates its title as it does the app's name.
func TestRender_ALegalDocumentsTitleIsolatesItsTitle(t *testing.T) {
	bind := map[string]interface{}{"shortName": "terms", "documentTitle": "Terms (2025)", "versionNumber": 1, "isCurrent": true}
	rtl := drawValuesPage(t, inArabic, "Acme Portal", "/layouts/no_menu_layout.html", "/legal_document.html", bind, nil)
	assert.Contains(t, rtl, "<title>"+lri+"Terms (2025)"+pdi+" – "+lri+"Acme Portal"+pdi+"</title>")
	ltr := drawValuesPage(t, func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, "en") },
		"Acme Portal", "/layouts/no_menu_layout.html", "/legal_document.html", bind, nil)
	assert.Contains(t, ltr, "<title>Terms (2025) – Acme Portal</title>")
}

// A logo standing in for the app's name says the name in its alt, isolated in a right-to-left page
// and as it is in a left-to-right one, in both layouts.
func TestRender_ALogosAltIsolatesTheAppsName(t *testing.T) {
	brands := &defaultBrandStub{brand: kitPageBrand(record.BrandAppearanceLight, true, false, false, true), assets: kitAssets}
	for _, layout := range cardLayouts {
		t.Run(layout.layout, func(t *testing.T) {
			rtl := drawValuesPage(t, inArabic, "Acme Portal!", layout.layout, layout.page, map[string]interface{}{}, brands)
			assert.Contains(t, rtl, `alt="`+lri+`Acme Portal!`+pdi+`"`)
			ltr := drawValuesPage(t, func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, "en") },
				"Acme Portal!", layout.layout, layout.page, map[string]interface{}{}, brands)
			assert.Contains(t, ltr, `alt="Acme Portal!"`)
		})
	}
}

// A client's display name keeps compact presentation on sign-in and consent screens even when
// stored with line breaks through the API (#1202 decision 10).
func TestRender_ClientDisplayNameKeepsCompactPresentationOnSignInAndConsent(t *testing.T) {
	en := func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, "en") }

	signIn := drawValuesPage(t, en, "Acme Portal", "/layouts/auth_layout.html", "/auth_pwd.html", map[string]interface{}{
		"layoutShowClientSection": true,
		"layoutClientName":        "Acme\r\nPortal",
		"email":                   accountAddress,
	}, nil)
	assert.Contains(t, signIn, "<p class=\"auth-client-name\"><bdi>Acme\r\nPortal</bdi></p>")
	assert.NotContains(t, signIn, "whitespace-pre-line")

	consent := drawValuesPage(t, en, "Acme Portal", "/layouts/auth_layout.html", "/consent.html", map[string]interface{}{
		"showClientSection": true,
		"clientName":        "Acme\r\nPortal",
	}, nil)
	assert.Contains(t, consent, "<p class=\"auth-client-name\"><bdi>Acme\r\nPortal</bdi></p>")
	assert.NotContains(t, consent, "whitespace-pre-line")
}

// Client descriptions preserve stored line breaks (LF, CRLF, lone CR and blank lines) in full on
// the sign-in layout and consent screen when visible, with whitespace-pre-line scoped to the
// isolated <bdi> alone, while client names stay compact, hidden/empty descriptions are omitted and
// unverified self-registered client warnings stay intact (#1202 decisions 3, 8 and 10).
func TestRender_ClientDescriptionPreservesLineBreaksOnSignInAndConsent(t *testing.T) {
	const multilineDesc = "Line 1\n\nLine 2\r\nLine 3\r<ops>"
	const expectedHTMLText = "Line 1\n\nLine 2\r\nLine 3\r&lt;ops&gt;"
	const rtlDesc = "فريق العمليات\n\nالدعم\r\nالمبيعات\rالتدقيق"

	assertMultilineDescription := func(t *testing.T, rendered, wantName, wantDesc string) {
		t.Helper()
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(rendered))
		require.NoError(t, err)

		nameEl := doc.Find("p.auth-client-name")
		require.Equal(t, 1, nameEl.Length())
		assert.False(t, nameEl.HasClass("whitespace-pre-line"), "client name container stays compact")
		nameBDI := nameEl.ChildrenFiltered("bdi")
		require.Equal(t, 1, nameBDI.Length())
		assert.False(t, nameBDI.HasClass("whitespace-pre-line"), "client name <bdi> stays compact")
		assert.Equal(t, wantName, nameBDI.Text())

		descEl := doc.Find("p.auth-client-description")
		require.Equal(t, 1, descEl.Length())
		assert.False(t, descEl.HasClass("whitespace-pre-line"), "whitespace-pre-line belongs on <bdi> alone")
		descBDI := descEl.ChildrenFiltered("bdi")
		require.Equal(t, 1, descBDI.Length())
		assert.True(t, descBDI.HasClass("whitespace-pre-line"), "client description <bdi> preserves line breaks")
		_, hasDir := descBDI.Attr("dir")
		assert.False(t, hasDir, "client description <bdi> uses automatic direction")
		assert.Equal(t, 0, descEl.Find("details").Length(), "public client descriptions stay unbounded")
		assert.Equal(t, 0, descEl.Find("ops").Length(), "angle brackets must be escaped")
		assert.Equal(t, wantDesc, descBDI.Text())
	}

	en := func(ctx context.Context) context.Context { return i18n.WithLocale(ctx, true, "en") }

	for _, tc := range []struct {
		name string
		page string
		bind map[string]interface{}
	}{
		{
			name: "sign-in password page",
			page: "/auth_pwd.html",
			bind: map[string]interface{}{
				"layoutShowClientSection": true,
				"layoutClientName":        "Acme\r\nPortal",
				"layoutClientDescription": multilineDesc,
				"email":                   accountAddress,
			},
		},
		{
			name: "sign-in one-time code page",
			page: "/auth_otp.html",
			bind: map[string]interface{}{
				"layoutShowClientSection": true,
				"layoutClientName":        "Acme\r\nPortal",
				"layoutClientDescription": multilineDesc,
			},
		},
		{
			name: "sign-in keep-signed-in page",
			page: "/auth_keep_signed_in.html",
			bind: map[string]interface{}{
				"layoutShowClientSection": true,
				"layoutClientName":        "Acme\r\nPortal",
				"layoutClientDescription": multilineDesc,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := drawValuesPage(t, en, "Acme Portal", "/layouts/auth_layout.html", tc.page, tc.bind, nil)
			assertMultilineDescription(t, out, "Acme\nPortal", "Line 1\n\nLine 2\nLine 3\n<ops>")
			assert.Contains(t, out, `<p class="auth-client-description"><bdi class="whitespace-pre-line">`+expectedHTMLText+`</bdi></p>`)
		})
	}

	t.Run("sign-in layout omits empty or hidden description", func(t *testing.T) {
		out := drawValuesPage(t, en, "Acme Portal", "/layouts/auth_layout.html", "/auth_pwd.html", map[string]interface{}{
			"layoutShowClientSection": true,
			"layoutClientName":        "Shop App",
			"layoutClientDescription": "",
			"email":                   accountAddress,
		}, nil)
		assert.NotContains(t, out, "auth-client-description")
		assert.NotContains(t, out, "whitespace-pre-line")
	})

	t.Run("consent page shows full multiline description and keeps name compact", func(t *testing.T) {
		out := drawValuesPage(t, en, "Acme Portal", "/layouts/auth_layout.html", "/consent.html", map[string]interface{}{
			"showClientSection": true,
			"clientName":        "Acme\r\nPortal",
			"clientDescription": multilineDesc,
			"scopes": []map[string]interface{}{
				{"Scope": "openid", "Description": "Verify your identity"},
			},
		}, nil)
		assertMultilineDescription(t, out, "Acme\nPortal", "Line 1\n\nLine 2\nLine 3\n<ops>")
		assert.Contains(t, out, `<p class="auth-client-description"><bdi class="whitespace-pre-line">`+expectedHTMLText+`</bdi></p>`)
		assert.NotContains(t, out, "notice-caution")
	})

	t.Run("consent page keeps self-registered unverified name compact with caution warning and no duplicate description", func(t *testing.T) {
		out := drawValuesPage(t, en, "Acme Portal", "/layouts/auth_layout.html", "/consent.html", map[string]interface{}{
			"showClientSection":    true,
			"clientName":           "\n\nSelf\r\nRegistered\rApp\n\n",
			"clientNameUnverified": true,
			"clientDescription":    "",
			"scopes": []map[string]interface{}{
				{"Scope": "openid", "Description": "Verify your identity"},
			},
		}, nil)
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(out))
		require.NoError(t, err)
		nameBDI := doc.Find("p.auth-client-name > bdi")
		require.Equal(t, 1, nameBDI.Length())
		assert.False(t, nameBDI.HasClass("whitespace-pre-line"))
		assert.Equal(t, 0, doc.Find("p.auth-client-description").Length())
		assert.NotContains(t, out, "whitespace-pre-line")
		assert.Equal(t, 1, doc.Find(".notice.notice-caution").Length())
	})

	t.Run("RTL description keeps automatic direction in English and Arabic on sign-in and consent", func(t *testing.T) {
		for _, lang := range []struct {
			name   string
			attach func(context.Context) context.Context
		}{
			{"en", en},
			{"ar", inArabic},
		} {
			signIn := drawValuesPage(t, lang.attach, "Acme Portal", "/layouts/auth_layout.html", "/auth_pwd.html", map[string]interface{}{
				"layoutShowClientSection": true,
				"layoutClientName":        "Shop App",
				"layoutClientDescription": rtlDesc,
				"email":                   accountAddress,
			}, nil)
			assertMultilineDescription(t, signIn, "Shop App", "فريق العمليات\n\nالدعم\nالمبيعات\nالتدقيق")

			consent := drawValuesPage(t, lang.attach, "Acme Portal", "/layouts/auth_layout.html", "/consent.html", map[string]interface{}{
				"showClientSection": true,
				"clientName":        "Shop App",
				"clientDescription": rtlDesc,
			}, nil)
			assertMultilineDescription(t, consent, "Shop App", "فريق العمليات\n\nالدعم\nالمبيعات\nالتدقيق")
		}
	})
}
