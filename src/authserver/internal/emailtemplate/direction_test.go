package emailtemplate

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A body rendered in a right-to-left language sets each value it interpolates apart in a span of
// the value's direction, decided on the server, and its subject isolates each value with the
// Unicode isolate characters, since a subject holds no markup (#936 decision 5). Every built-in
// language is left to right, and its output is what it was. he, a language no email is written in,
// stands in for a right-to-left one: its text is the English the tests give it.

// The isolate characters, by code point.
const (
	lri = "\u2066" // LEFT-TO-RIGHT ISOLATE
	fsi = "\u2068" // FIRST STRONG ISOLATE
	pdi = "\u2069" // POP DIRECTIONAL ISOLATE
)

// withCodesLeft offers the codes left, a number, beside the name.
var withCodesLeft = &Email{ID: "codes_left", Placeholders: []Placeholder{{Name: Name}, {Name: CodesLeft}}}

// renderRightToLeft renders text in he with values, labelling the button of an email that has one.
func renderRightToLeft(t *testing.T, email *Email, text Text, values Values) Rendered {
	t.Helper()
	if email.HasButton() {
		text.ButtonLabel = "Reset password"
	}
	rendered, err := email.Render("he", text, values, testLook)
	require.NoError(t, err)
	return rendered
}

func TestRender_ARightToLeftBodySetsEachValueApart(t *testing.T) {
	arabic := testValues
	arabic.Name = "علي"
	markup := testValues
	markup.Name = "<b>Ana</b>"
	counted := testValues
	counted.CodesLeft = 3

	for _, tc := range []struct {
		name   string
		email  *Email
		values Values
		body   string
		want   string
	}{
		{"a value with no right-to-left letter is left to right", everything, testValues, "Hello {{name}}, from {{app_name}}.",
			`<p>Hello <span dir="ltr">Ana</span>, from <span dir="ltr">Acme Portal</span>.</p>` + "\n"},
		{"a value with a right-to-left letter is right to left", everything, arabic, "Hello {{name}}.",
			`<p>Hello <span dir="rtl">علي</span>.</p>` + "\n"},
		{"a value is escaped inside its span", everything, markup, "Hello {{name}}.",
			`<p>Hello <span dir="ltr">&lt;b&gt;Ana&lt;/b&gt;</span>.</p>` + "\n"},
		{"the expiry", everything, testValues, "It expires in {{expiry}}.",
			`<p>It expires in <span dir="ltr">5 minutes</span>.</p>` + "\n"},
		{"the code inside a sentence", everything, testValues, "Your code is {{code}}.",
			`<p>Your code is <span dir="ltr">482915</span>.</p>` + "\n"},
		{"the link's span goes around its <a>", everything, testValues, "{{link}}",
			`<p><span dir="ltr">` + linkTo(escapedLink, escapedLink) + "</span></p>\n"},
		{"the link inside a link's text is set apart inside it", everything, testValues, "[Open {{link}}](https://acme.example)",
			"<p>" + linkTo("https://acme.example", `Open <span dir="ltr">`+escapedLink+"</span>") + "</p>\n"},
		{"the link as a destination is no value shown", everything, testValues, "[Reset your password]({{link}})",
			"<p>" + linkTo(escapedLink, "Reset your password") + "</p>\n"},
		{"a number is left as it is", withCodesLeft, counted, "Codes left: {{codes_left}}.",
			"<p>Codes left: 3.</p>\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rendered := renderRightToLeft(t, tc.email, Text{Subject: "Subject", Body: tc.body}, tc.values)
			assert.Equal(t, tc.want, string(rendered.Body))
		})
	}
}

// The boxed code reads left to right in a right-to-left email.
func TestRender_ARightToLeftBoxedCodeIsLeftToRight(t *testing.T) {
	rendered := renderRightToLeft(t, everything, Text{Subject: "Subject", Body: "{{code}}"}, testValues)
	assert.Equal(t, `<p dir="ltr" style="margin: 0 0 16px; padding: 12px 16px; background-color: #f0ecf2; border: 1px solid #ddd7e1; border-radius: 8px; color: #201a26; font-family: ui-monospace, monospace; font-size: 28px; font-weight: 600; letter-spacing: 4px; line-height: 36px; text-align: center;">482915</p>`+"\n",
		string(rendered.Body))
}

func TestRender_ARightToLeftSubjectIsolatesEachValue(t *testing.T) {
	arabic := testValues
	arabic.Name = "علي"
	counted := testValues
	counted.CodesLeft = 3

	for _, tc := range []struct {
		name    string
		email   *Email
		values  Values
		subject string
		want    string
	}{
		{"a value with no right-to-left letter", everything, testValues, "{{app_name}} - code {{code}}",
			lri + "Acme Portal" + pdi + " - code " + lri + "482915" + pdi},
		{"a value with a right-to-left letter", everything, arabic, "Hello {{name}}", "Hello " + fsi + "علي" + pdi},
		{"the expiry", everything, testValues, "Valid for {{expiry}}", "Valid for " + lri + "5 minutes" + pdi},
		{"escaped braces are text", everything, testValues, `Use \{{name}}`, "Use {{name}}"},
		{"a number is left as it is", withCodesLeft, counted, "{{codes_left}} codes left", "3 codes left"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rendered := renderRightToLeft(t, tc.email, Text{Subject: tc.subject, Body: "Hello {{name}}."}, tc.values)
			assert.Equal(t, tc.want, rendered.Subject)
		})
	}
}

// Every built-in email in every built-in language but Arabic is left to right: its body sets no
// value apart and its subject holds no isolate character. Arabic, read right to left, sets each
// value apart.
func TestRender_EveryBuiltInLanguageButArabicSetsNoValueApart(t *testing.T) {
	values := testValues
	values.CodesLeft = 3
	for _, email := range BuiltIns() {
		for _, lang := range Languages {
			if lang == "ar" {
				continue
			}
			t.Run(email.ID+"/"+lang, func(t *testing.T) {
				rendered, err := email.Render(lang, email.BuiltIn[lang], values, testLook)
				require.NoError(t, err)
				assert.NotContains(t, string(rendered.Body), "dir=")
				for _, mark := range []string{lri, fsi, pdi} {
					assert.NotContains(t, rendered.Subject, mark)
					assert.NotContains(t, string(rendered.Body), mark)
				}
			})
		}
	}
}
