package emailtemplate

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

type swDraftEmail struct {
	Subject     string `yaml:"subject"`
	ButtonLabel string `yaml:"button_label"`
	Body        string `yaml:"body"`
}

var swDraftPlaceholderRe = regexp.MustCompile(`\{\{[a-z_]+\}\}`)

func loadSwDraftEmails(t *testing.T) map[string]swDraftEmail {
	t.Helper()
	path := filepath.Join("testdata", "sw_draft", "emails.yaml")
	data, err := os.ReadFile(path)
	require.NoError(t, err, "reading Swahili email drafts %s", path)
	var drafts map[string]swDraftEmail
	require.NoError(t, yaml.Unmarshal(data, &drafts), "parsing Swahili email drafts %s", path)
	require.NotEmpty(t, drafts, "Swahili email drafts %s is empty", path)
	return drafts
}

func uniquePlaceholders(s string) []string {
	matches := swDraftPlaceholderRe.FindAllString(s, -1)
	slices.Sort(matches)
	return slices.Compact(matches)
}

// TestSwDraft_All19EmailsMatchContractsAndEnglish validates slice 3's Swahili drafts of all 19
// built-in emails outside emailtemplate.Languages and BuiltIns until slice 7 enables Swahili
// (#1182 decisions 3, 4 and 10).
func TestSwDraft_All19EmailsMatchContractsAndEnglish(t *testing.T) {
	drafts := loadSwDraftEmails(t)
	builtIns := BuiltIns()
	require.Len(t, drafts, len(builtIns), "draft must cover every built-in email and no extras")

	for _, email := range builtIns {
		t.Run(email.ID, func(t *testing.T) {
			draft, ok := drafts[email.ID]
			require.Truef(t, ok, "missing Swahili draft for email %q", email.ID)

			en := email.BuiltIn["en"]
			text := Text{
				Subject:     draft.Subject,
				ButtonLabel: draft.ButtonLabel,
				Body:        strings.TrimRight(draft.Body, "\n"),
			}

			// Format, length, required/offered placeholder, button-alone and link-destination rules.
			assert.Empty(t, email.Check(text), "Swahili draft breaks email format rules")
			assert.NotEmpty(t, text.Subject)
			assert.NotEqual(t, en.Subject, text.Subject, "subject is still English")
			assert.Equal(t, email.HasButton(), text.ButtonLabel != "", "button label present exactly when email offers button")
			if email.HasButton() {
				assert.NotEqual(t, en.ButtonLabel, text.ButtonLabel, "button label is still English")
			}

			// Placeholder parity with English in both subject and body.
			assert.Equal(t, uniquePlaceholders(en.Subject), uniquePlaceholders(text.Subject), "subject placeholders must match English")
			assert.Equal(t, uniquePlaceholders(en.Body), uniquePlaceholders(text.Body), "body placeholders must match English")

			// Render smoke check: valid HTML, no unreplaced placeholders, matching structural elements.
			vals := testValues
			vals.CodesLeft = 7
			rendered, err := email.Render("en", text, vals, testLook)
			require.NoError(t, err)
			htmlBody := string(rendered.Body)
			assert.NotContains(t, htmlBody, "{{", "every body placeholder is replaced")
			assert.NotContains(t, rendered.Subject, "{{", "every subject placeholder is replaced")
			if email.HasButton() {
				assert.Contains(t, htmlBody, ">"+text.ButtonLabel+"</a>", "button label rendered")
			}
			if strings.Contains(en.Body, "**") {
				assert.Contains(t, htmlBody, "<strong>", "warning/emphasis stays bold")
			}
			if strings.Contains(en.Body, "{{link}}") {
				assert.Contains(t, htmlBody, escapedLink, "action link rendered")
			}
			if strings.Contains(en.Body, "{{code}}") {
				assert.Contains(t, htmlBody, vals.Code, "verification code rendered")
			}
			if strings.Contains(en.Body, "{{codes_left}}") {
				assert.Contains(t, htmlBody, "7", "remaining recovery code count rendered")
			}

			// Greeting and closing conventions.
			if strings.HasPrefix(en.Body, "Hello {{name}},") {
				assert.Truef(t, strings.HasPrefix(text.Body, "Habari {{name}},"), "expected named Swahili greeting; got %q", text.Body)
			} else if strings.HasPrefix(en.Body, "Hello,") {
				assert.Truef(t, strings.HasPrefix(text.Body, "Habari,"), "expected unnamed Swahili greeting; got %q", text.Body)
			}
			if strings.HasSuffix(en.Body, "Best regards,\n{{app_name}}") {
				assert.Truef(t, strings.HasSuffix(text.Body, "Kwa heshima,\n{{app_name}}"), "expected Swahili closing; got %q", text.Body)
			}

			// Decision 4: every {{expiry}} sentence frames the duration as a length of time so
			// "saa 1" cannot be mistaken for a clock hour (7:00 on a Swahili clock).
			if strings.Contains(text.Body, "{{expiry}}") {
				assert.Contains(t, text.Body, "muda wa {{expiry}}", "expiry sentence must frame {{expiry}} as a duration (muda wa {{expiry}})")
			}

			// 1:1 alignment with sign-in page's "Forgot your password?" link where English quotes it.
			if strings.Contains(en.Body, `"Forgot your password?"`) {
				assert.Contains(t, text.Body, `"Umesahau nenosiri?"`, `must quote "Umesahau nenosiri?" matching auth.pwd.forgot_password`)
			}
		})
	}
}

// TestSwDraft_SharedTermsAndDurationUnitOrder checks that Swahili's unit-before-number duration
// order produces the expected phrases and that the three code concepts stay distinct across the
// relevant email drafts.
func TestSwDraft_SharedTermsAndDurationUnitOrder(t *testing.T) {
	swExpiry := expiryNames{
		order: expiryUnitFirst,
		join:  " ",
		units: map[string]expiryUnit{
			"one":   {minute: "dakika", hour: "saa"},
			"other": {minute: "dakika", hour: "saa"},
		},
	}
	assert.Equal(t, "dakika 1", phraseOf(swExpiry, "sw", 1, func(u expiryUnit) string { return u.minute }))
	assert.Equal(t, "dakika 5", phraseOf(swExpiry, "sw", 5, func(u expiryUnit) string { return u.minute }))
	assert.Equal(t, "saa 1", phraseOf(swExpiry, "sw", 1, func(u expiryUnit) string { return u.hour }))
	assert.Equal(t, "saa 24", phraseOf(swExpiry, "sw", 24, func(u expiryUnit) string { return u.hour }))

	drafts := loadSwDraftEmails(t)

	// Email verification code uses msimbo (wako) wa uthibitishaji wa barua pepe.
	assert.Contains(t, strings.ToLower(drafts["verification_code"].Body), "msimbo wako wa uthibitishaji wa barua pepe")

	// Recovery code notices use msimbo/misimbo ya kurejesha akaunti.
	assert.Contains(t, strings.ToLower(drafts["recovery_code_used"].Subject), "msimbo wa kurejesha akaunti")
	assert.Contains(t, strings.ToLower(drafts["recovery_code_used"].Body), "misimbo yako ya kurejesha akaunti")
	assert.Contains(t, strings.ToLower(drafts["recovery_codes_replaced"].Subject), "misimbo yako ya kurejesha akaunti")

	// Two-factor notices use uthibitishaji wa hatua mbili and programu (yako) ya uthibitishaji.
	authenticatorRe := regexp.MustCompile(`programu (?:yako |mpya )?ya uthibitishaji`)
	for _, id := range []string{"otp_enabled", "otp_disabled", "otp_disabled_by_administrator", "otp_lockout"} {
		bodyLower := strings.ToLower(drafts[id].Body)
		assert.Contains(t, bodyLower, "uthibitishaji wa hatua mbili", id)
		assert.Regexp(t, authenticatorRe, bodyLower, id)
	}

	// Decision 10: sw stays outside emailtemplate.Languages until slice 7 enables it.
	assert.NotContains(t, Languages, "sw", "sw must stay outside built-in email languages through slice 6")

	// Reconciled Swahili grammar checks across notices.
	assert.NotContains(t, drafts["otp_enabled"].Body, "Ulikuja pamoja na", "avoid ambiguous 2nd-person u- prefix; name the subject clearly")
	assert.Contains(t, drafts["otp_disabled"].Body, "havifanyi kazi tena", "use class 8 compound-subject agreement for programu + misimbo")
	assert.Contains(t, drafts["otp_disabled_by_administrator"].Body, "havifanyi kazi tena", "use class 8 compound-subject agreement for programu + misimbo")
	assert.Contains(t, drafts["password_reset"].Body, "uliliweka upya mwenyewe", "preserve class 5 object concord for nenosiri")
}
