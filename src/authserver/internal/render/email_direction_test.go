package render

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
)

// An email carries its direction on its layout, each value it interpolates in a <span dir>, and
// isolate characters in its subject and its plain-text part, where markup cannot go (#936 decision
// 5). A left-to-right email gains dir="ltr" on <html> and its tables and nothing else. A
// right-to-left one is drawn with the stand-in, he with the English text, one step below the
// exported renderers, which accept only the languages the emails are written in (decision 1).

// emailDirectionBrand is a light brand with footer links and the three contact values, and no logo,
// so the app name is drawn as text above the body.
func emailDirectionBrand() *record.Brand {
	return footerBrand(threeLinks, "help@acme.example", "https://acme.example/support", "+442079460958")
}

// drawRightToLeft draws email right to left with its English text and values, in
// emailDirectionBrand.
func drawRightToLeft(t *testing.T, email *emailtemplate.Email, values emailtemplate.Values) emailtemplate.Message {
	t.Helper()
	ctx := i18n.WithRightToLeftStandIn(reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"}))
	message, err := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL).
		drawEmail(ctx, email, "he", email.BuiltIn["en"], values, DefaultPageBrand(ctx, &defaultBrandStub{brand: emailDirectionBrand()}))
	require.NoError(t, err)
	return message
}

// layoutTables are the email layout's tables, the area behind the card, the card and the footer
// under it; the button's table is the body's.
func layoutTables(t *testing.T, html string) *goquery.Selection {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	return doc.Find("table").Not("[data-email-button]")
}

// cardCell is the card's text cell, which holds the body.
func cardCell(t *testing.T, html string) *goquery.Selection {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	return doc.Find("main").Closest("td")
}

// Every built-in email, in every language it is written in but Arabic, which is read right to left,
// writes dir="ltr" on each of the layout's tables and aligns its card's text left, and sets no value
// apart: no span or paragraph of its own direction, and no isolate character in its HTML, its
// subject or its plain-text part.
func TestRenderEmail_ALeftToRightEmailGainsItsDirectionOnItsTablesAndNothingElse(t *testing.T) {
	for _, email := range emailtemplate.BuiltIns() {
		for _, lang := range emailtemplate.Languages {
			if lang == "ar" {
				continue
			}
			t.Run(email.ID+"/"+lang, func(t *testing.T) {
				message := renderDefinition(t, email, lang, emailDirectionBrand())

				tables := layoutTables(t, message.HTML)
				assert.Equal(t, 3, tables.Length(), "the area behind the card, the card and the footer")
				tables.Each(func(_ int, table *goquery.Selection) {
					dir, _ := table.Attr("dir")
					assert.Equal(t, "ltr", dir)
				})
				assert.Equal(t, "left", styleOf(cardCell(t, message.HTML))["text-align"])

				assert.NotContains(t, message.HTML, "<span dir=")
				assert.NotContains(t, message.HTML, "<p dir=")
				text, err := emaildelivery.PlainText(message.HTML)
				require.NoError(t, err)
				for _, part := range []string{message.HTML, message.Subject, text} {
					assert.NotContains(t, part, lri)
					assert.NotContains(t, part, fsi)
					assert.NotContains(t, part, pdi)
				}
			})
		}
	}
}

// A right-to-left email repeats dir="rtl" on each of the layout's tables, since webmail clients
// discard <html> and <body>, and aligns its card's text right, written as the physical side, which
// every client honors.
func TestDrawEmail_ARightToLeftEmailIsLaidOutRightToLeft(t *testing.T) {
	message := drawRightToLeft(t, emailtemplate.PasswordResetLink, definitionValues)

	tables := layoutTables(t, message.HTML)
	assert.Equal(t, 3, tables.Length(), "the area behind the card, the card and the footer")
	tables.Each(func(_ int, table *goquery.Selection) {
		dir, _ := table.Attr("dir")
		assert.Equal(t, "rtl", dir)
	})
	assert.Equal(t, "right", styleOf(cardCell(t, message.HTML))["text-align"])
}

// In a right-to-left email each value the body interpolates is set apart in a span of its
// direction, a link's span around its <a>; the app name above the body and each value of the
// footer are too, while the footer's own words and the support page's label, catalog text, are not.
func TestDrawEmail_ARightToLeftEmailSetsEachValueApart(t *testing.T) {
	html := drawRightToLeft(t, emailtemplate.PasswordResetLink, definitionValues).HTML

	assert.Contains(t, html, "<p>Hello <span dir=\"ltr\">Ana</span>,</p>")
	assert.Contains(t, html, "<p><span dir=\"ltr\"><a href=\""+buttonLink+"\" style=\"color: "+blueberryLight.link+";\">"+
		buttonLink+"</a></span></p>")
	assert.Contains(t, html, "<p>The link expires in <span dir=\"ltr\">5 minutes</span>.</p>")
	assert.Contains(t, html, "<br>\n<span dir=\"ltr\">Acme Portal</span></p>", "the app name signing the body")
	assert.Contains(t, html, "text-align: center;\"><span dir=\"ltr\">Acme Portal</span></p>", "the app name above the body")

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	var footerValues []string
	doc.Find("footer span[dir]").Each(func(_ int, span *goquery.Selection) {
		dir, _ := span.Attr("dir")
		assert.Equal(t, "ltr", dir)
		assert.Equal(t, 1, span.Children().Filter("a").Length(), "a link's span goes around its <a>")
		footerValues = append(footerValues, span.Text())
	})
	assert.Equal(t, []string{"Privacy", "Status", "Acme", "help@acme.example", "+442079460958"}, footerValues)
	assert.Equal(t, 0, doc.Find(`footer a[href="https://acme.example/support"]`).Closest("span[dir]").Length(),
		"the support page's label is the catalog's text, not a value")
}

// A value holding a right-to-left letter, a name in Arabic, is set apart right to left, in the body
// and, through the first strong isolate, in the subject.
func TestDrawEmail_AValueInARightToLeftScriptIsSetApartRightToLeft(t *testing.T) {
	values := definitionValues
	values.Name = "علي"
	notice := &emailtemplate.Email{
		ID: "notice", Placeholders: []emailtemplate.Placeholder{{Name: emailtemplate.Name}},
		BuiltIn: map[string]emailtemplate.Text{"en": {Subject: "For {{name}}", Body: "Hello {{name}},"}},
	}

	message := drawRightToLeft(t, notice, values)

	assert.Contains(t, message.HTML, "<p>Hello <span dir=\"rtl\">علي</span>,</p>")
	assert.Equal(t, "For "+fsi+"علي"+pdi, message.Subject)
}

// The verification code's box is left to right in a right-to-left email, and the subject isolates
// the code it names.
func TestDrawEmail_ARightToLeftEmailsCodeBoxIsLeftToRight(t *testing.T) {
	message := drawRightToLeft(t, emailtemplate.VerificationCode, definitionValues)

	assert.Contains(t, message.HTML, "<p dir=\"ltr\" style=\"margin: 0 0 16px; padding: 12px 16px;")
	assert.Contains(t, message.HTML, ">482915</p>")
	assert.Equal(t, "Email verification - code "+lri+"482915"+pdi, message.Subject)
}

// The plain-text part of a right-to-left email isolates each value the HTML set apart, as the
// subject does, and the URL of a link written after its label, and nothing else.
func TestDrawEmail_ARightToLeftEmailsPlainTextIsolatesEachValue(t *testing.T) {
	values := emailtemplate.Values{Name: "Ana", Link: "https://auth.example.com/reset-password?code=abc", Expiry: 5 * time.Minute}

	text, err := emaildelivery.PlainText(drawRightToLeft(t, emailtemplate.PasswordResetLink, values).HTML)

	require.NoError(t, err)
	assert.Equal(t, "Hello "+lri+"Ana"+pdi+`,

You can reset your password by clicking the link below:

`+lri+`https://auth.example.com/reset-password?code=abc`+pdi+`

The link expires in `+lri+`5 minutes`+pdi+`.

If you have trouble clicking the link, you can copy and paste it into your web browser.

In case you didn't request a password reset, kindly disregard this email.

Best regards,
`+lri+`Acme Portal`+pdi+`

`+lri+`Privacy <https://acme.example/privacy>`+pdi+` · `+lri+`Status <https://status.acme.example/>`+pdi+` · `+lri+`Acme <https://acme.example/>`+pdi+`

Need help? `+lri+`help@acme.example`+pdi+` · `+lri+`+442079460958`+pdi+` · Support page `+lri+`<https://acme.example/support>`+pdi+`
`, text)
}

// Every built-in email drawn right to left keeps to what an email client draws, as it does left to
// right.
func TestDrawEmail_EveryBuiltInEmailRightToLeftIsDrawnInlineAlone(t *testing.T) {
	brand := kitPageBrand(record.BrandAppearanceLight, true, false, false, true)
	brand.FooterLinks = threeLinks
	brand.SupportEmail, brand.SupportURL, brand.SupportPhone = "help@acme.example", "https://acme.example/support", "+442079460958"
	ctx := i18n.WithRightToLeftStandIn(reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"}))
	renderer := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL)
	page := DefaultPageBrand(ctx, &defaultBrandStub{brand: brand, assets: kitAssets})

	for _, email := range emailtemplate.BuiltIns() {
		t.Run(email.ID, func(t *testing.T) {
			message, err := renderer.drawEmail(ctx, email, "he", email.BuiltIn["en"], definitionValues, page)
			require.NoError(t, err)
			assertDrawnInlineAlone(t, message.HTML)
			assert.Contains(t, message.HTML, "<span dir=\"ltr\">", "its values are set apart")
		})
	}
}
