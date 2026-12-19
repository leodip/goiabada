package renderintegration

import (
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// registrationEmailWarningRe matches the opening tag of the caution under the registration choices.
var registrationEmailWarningRe = regexp.MustCompile(`<div class="notice notice-caution" id="selfRegistrationEmailWarning"[^>]*>`)

// emailVerificationRowRe matches the opening tag of the email verification row.
var emailVerificationRowRe = regexp.MustCompile(`<label class="check-row" for="selfRegistrationRequiresEmailVerification" id="emailVerificationRow"[^>]*>`)

const registrationEmailWarningEn = "Email isn't set up, so nobody can register: set it up, or stop requiring email verification."

// The General page warns, under the registration choices, that nobody can register while both
// registration switches are on and email is off, which is when the auth server refuses it (#526
// decision 4). The page script shows it again as the switches change; what the HTML decides is that
// it is there and whether it starts shown, for each pair of switches and email state, and that the
// script reads email's state from the same value the template did.
func TestRender_AdminSettingsGeneralWarnsWhenRegistrationNeedsEmail(t *testing.T) {
	cases := []struct {
		name                 string
		selfRegistration     bool
		requiresVerification bool
		smtpEnabled          bool
		shown                bool
	}{
		{"both switches on, email off", true, true, false, true},
		{"both switches on, email on", true, true, true, false},
		{"verification off, email off", true, false, false, false},
		{"self-registration off, email off", false, true, false, false},
		{"both switches off, email off", false, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsGeneral{
					AppName: "Goiabada", PasswordPolicy: "low",
					SelfRegistrationEnabled:                   tc.selfRegistration,
					SelfRegistrationRequiresEmailVerification: tc.requiresVerification,
					PKCERequired:                              true,
				},
			}, "en", tc.smtpEnabled)

			warning := registrationEmailWarningRe.FindString(out)
			require.NotEmpty(t, warning, "the caution is rendered whatever the switches, for the script to show")
			assert.Contains(t, html.UnescapeString(out), registrationEmailWarningEn)
			if tc.shown {
				assert.NotContains(t, warning, " hidden", "the caution starts shown")
			} else {
				assert.Contains(t, warning, " hidden", "the caution starts hidden")
			}

			if tc.smtpEnabled {
				assert.Contains(t, out, `data-smtp-enabled="true"`)
			} else {
				assert.Contains(t, out, `data-smtp-enabled="false"`)
			}
			assert.Contains(t, out, `src="/static/pages/admin-settings-general.js`)
		})
	}
}

// The caution is about email verification: it closes the list of the user registration choices,
// before Dynamic client registration's own list and the OAuth2 flows, and links to the email settings
// it asks for.
func TestRender_AdminSettingsGeneralPutsTheWarningUnderEmailVerification(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsGeneral{SelfRegistrationEnabled: true,
			SelfRegistrationRequiresEmailVerification: true, PasswordPolicy: "low"},
	}, "en", false)

	verification := strings.Index(out, `<input type="checkbox" id="selfRegistrationRequiresEmailVerification"`)
	registration := strings.Index(out, `<input type="checkbox" id="dynamicClientRegistrationEnabled"`)
	warning := strings.Index(out, `id="selfRegistrationEmailWarning"`)
	flows := strings.Index(out, `<input type="checkbox" id="pkceRequired"`)
	require.NotEqual(t, -1, verification)
	require.NotEqual(t, -1, registration)
	require.NotEqual(t, -1, warning)
	require.NotEqual(t, -1, flows)
	assert.Less(t, verification, warning)
	assert.Less(t, warning, registration)
	assert.Less(t, registration, flows)
	assert.Contains(t, out[verification:warning], `</div>`, "the warning follows the registration choices' list")
	assert.Contains(t, out[warning:registration], `<div class="check-list">`, "Dynamic client registration is a list of its own")
	assert.Contains(t, out[warning:registration], `<a class="text-link" href="/admin/settings/email">Email settings</a>`)
}

// Email verification governs nothing while registration is off, so its row starts hidden then, and
// is hidden rather than disabled, so the choice made before is still sent and kept.
func TestRender_AdminSettingsGeneralShowsVerificationOnlyWithRegistration(t *testing.T) {
	for _, registration := range []bool{true, false} {
		out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsGeneral{SelfRegistrationEnabled: registration,
				SelfRegistrationRequiresEmailVerification: true, PasswordPolicy: "low"},
		}, "en", true)

		row := emailVerificationRowRe.FindString(out)
		require.NotEmpty(t, row)
		assert.Equal(t, !registration, strings.Contains(row, " hidden"), "registration on: %v", registration)
		box := regexp.MustCompile(`<input type="checkbox" id="selfRegistrationRequiresEmailVerification"[^>]*>`).FindString(out)
		require.NotEmpty(t, box)
		assert.NotContains(t, box, "disabled")
		assert.Contains(t, box, " checked")
	}
}

// The verification hint says the choice needs email set up (#526 decision 4).
func TestRender_AdminSettingsGeneralVerificationHintSaysItNeedsEmail(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "low"},
	}, "en", true)

	assert.Contains(t, html.UnescapeString(out), "A new account is activated through a link sent to its email address. This needs email set up.")
}

// policyCardRe matches one password policy's option card, capturing its value and the card's
// markup up to the next card or the fieldset's end.
var policyCardRe = regexp.MustCompile(`(?s)<label class="option-card">\s*<input type="radio" name="passwordPolicy" value="([a-z]+)".*?</label>`)

// policyCards answers each password policy's card in page order, by its value.
func policyCards(t *testing.T, out string) (order []string, cards map[string]string) {
	t.Helper()
	cards = map[string]string{}
	for _, m := range policyCardRe.FindAllStringSubmatch(out, -1) {
		order = append(order, m[1])
		cards[m[1]] = html.UnescapeString(m[0])
	}
	return order, cards
}

// The password policy is five option cards, the NIST SP 800-63B one first and the four older ones
// after it in their order, each saying what its policy asks, the stored one chosen (#550 decision 3).
func TestRender_AdminSettingsGeneralOffersEachPasswordPolicy(t *testing.T) {
	for _, stored := range []string{"nist", "none", "low", "medium", "high"} {
		t.Run(stored, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: stored},
			}, "en", true)

			checked := regexp.MustCompile(`<input type="radio" name="passwordPolicy" value="([a-z]+)" checked`).FindAllStringSubmatch(out, -1)
			require.Len(t, checked, 1, "one policy is chosen")
			assert.Equal(t, stored, checked[0][1])
			order, _ := policyCards(t, out)
			assert.Equal(t, []string{"nist", "none", "low", "medium", "high"}, order)
		})
	}
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "medium"},
	}, "en", true)
	assert.Contains(t, out, "At least 10 characters, with a lowercase letter, an uppercase letter, a number and a symbol.")
}

// The NIST card names the guideline, says what it asks for, and why it is the recommended policy:
// length and a check against the passwords attackers try first, not required character types
// (#550 decision 3). The radio is named by the card's name and described by both lines.
func TestRender_AdminSettingsGeneralExplainsTheNistPolicy(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "low"},
	}, "en", true)
	_, cards := policyCards(t, out)
	nist := cards["nist"]
	require.NotEmpty(t, nist)

	assert.Contains(t, nist, `<span class="choice-label" id="policy-name-nist">NIST SP 800-63B</span>`)
	assert.Contains(t, nist, `aria-labelledby="policy-name-nist"`)
	assert.Contains(t, nist, `aria-describedby="policy-hint-nist policy-why-nist"`)
	assert.Contains(t, nist, `<span class="field-hint" id="policy-hint-nist">At least 15 characters, any characters at all. A commonly used password is refused, and so is the account's email address, username or the app's name, or a simple variation of them.</span>`)
	assert.Contains(t, nist, `<span class="field-hint" id="policy-why-nist">Recommended. It follows the US National Institute of Standards and Technology's guideline for a password that may be the only thing a sign-in checks: length, and a check against the passwords attackers try first, rather than required kinds of character, which make a password harder to remember without making it harder to guess.</span>`)
	assert.NotContains(t, nist, "Falls short of NIST SP 800-63B.")
}

// Each of the four older cards keeps its own hint and gains a line saying it falls short of NIST,
// which describes its radio too, so choosing one is a departure made knowingly (#550 decision 1).
func TestRender_AdminSettingsGeneralSaysTheOlderPoliciesFallShortOfNist(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
	}, "en", true)
	_, cards := policyCards(t, out)

	for policy, hint := range map[string]string{
		"none":   "At least 1 character.",
		"low":    "At least 6 characters.",
		"medium": "At least 8 characters, with a lowercase letter, an uppercase letter and a number.",
		"high":   "At least 10 characters, with a lowercase letter, an uppercase letter, a number and a symbol.",
	} {
		card := cards[policy]
		require.NotEmpty(t, card, policy)
		assert.Contains(t, card, `id="policy-hint-`+policy+`">`+hint+`</span>`, policy)
		assert.Contains(t, card, `<span class="field-hint" id="policy-short-`+policy+`">Falls short of NIST SP 800-63B.</span>`, policy)
		assert.Contains(t, card, `aria-describedby="policy-hint-`+policy+` policy-short-`+policy+`"`, policy)
	}
}

// The NIST card and the older cards' line in Brazilian Portuguese, from that catalog, with no raw
// key leaking.
func TestRender_AdminSettingsGeneralPasswordPoliciesInPtBR(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
	}, "pt-BR", true)
	_, cards := policyCards(t, out)

	assert.Contains(t, cards["nist"], ">NIST SP 800-63B</span>")
	assert.Contains(t, cards["nist"], ">Pelo menos 15 caracteres, de qualquer tipo. Uma senha comum é recusada, assim como o endereço de e-mail da conta, o nome de usuário ou o nome do aplicativo, ou uma variação simples deles.</span>")
	//nolint:misspell // the pt-BR catalog's text: "Instituto" is Portuguese, not a misspelling of "Institution"
	assert.Contains(t, cards["nist"], ">Recomendada. Segue a diretriz do Instituto Nacional de Padrões e Tecnologia dos EUA (NIST) para uma senha que pode ser a única coisa verificada ao entrar: comprimento, e uma verificação contra as senhas que atacantes tentam primeiro, em vez de tipos de caractere obrigatórios, que tornam uma senha mais difícil de lembrar sem torná-la mais difícil de adivinhar.</span>")
	for _, policy := range []string{"none", "low", "medium", "high"} {
		assert.Contains(t, cards[policy], ">Não atende ao NIST SP 800-63B.</span>", policy)
	}
	assert.NotContains(t, out, "adminconsole.admin_settings.general.")
}

// A change of issuer asks first, against the issuer the auth server holds: after a refused save the
// field shows what was sent and the comparison is still with the stored one, so saving the same
// issuer again asks again (#562 decision 6).
func TestRender_AdminSettingsGeneralAsksBeforeChangingTheIssuer(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings":       adminsettingshandlers.SettingsGeneral{Issuer: "https://new.example", PasswordPolicy: "low"},
		"storedSettings": adminsettingshandlers.SettingsGeneral{Issuer: "https://auth.example", PasswordPolicy: "low"},
		"error":          "App name is too long.",
		"errorField":     "appName",
	}, "en", true)

	issuer := regexp.MustCompile(`<input class="control" id="issuer"[^>]*>`).FindString(out)
	require.NotEmpty(t, issuer)
	assert.Contains(t, issuer, `value="https://new.example"`)
	assert.Contains(t, issuer, `data-stored-value="https://auth.example"`)
	assert.Contains(t, html.UnescapeString(issuer), `data-confirm="You're changing the issuer.`)
	assert.Contains(t, out, `data-confirm-dialog="confirmSave"`)
	assert.Contains(t, out, `id="confirmSave_modalDialog"`)
}

// A refusal about a field draws its message directly under that field before its help, names it
// first in the field's description, marks the field invalid and focuses it, with no top notice; a
// refusal naming no field keeps #general-error at the top and marks nothing (#845).
func TestRender_AdminSettingsGeneralMarksTheRefusedField(t *testing.T) {
	for _, tc := range []struct {
		field string
		hint  string
	}{
		{"appName", "appNameHint"},
		{"issuer", "issuerHint"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
				"settings":       adminsettingshandlers.SettingsGeneral{AppName: "App", Issuer: "goiabada", PasswordPolicy: "low"},
				"storedSettings": adminsettingshandlers.SettingsGeneral{Issuer: "https://auth.example", PasswordPolicy: "low"},
				"error":          "Refused & <bad>.",
				"errorField":     tc.field,
			}, "en", true)

			assert.NotContains(t, out, `id="general-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, `<input class="control" id="`+tc.field+`"[^>]* aria-describedby="`+tc.field+`-error `+tc.hint+`" aria-invalid="true" autofocus[^>]*>\s*<p class="field-error" id="`+tc.field+`-error">Refused &amp; &lt;bad&gt;\.</p>\s*<p class="field-hint" id="`+tc.hint+`"`, out)
			assert.Equal(t, 1, strings.Count(out, "Refused &amp; &lt;bad&gt;."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings":       adminsettingshandlers.SettingsGeneral{AppName: "App", Issuer: "https://auth.example", PasswordPolicy: "low"},
			"storedSettings": adminsettingshandlers.SettingsGeneral{Issuer: "https://auth.example", PasswordPolicy: "low"},
			"error":          "Too many requests.",
			"errorField":     "",
		}, "en", true)

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="general-error">`)
		assert.Contains(t, out, `<p>Too many requests.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}

// The same page in Brazilian Portuguese, the locale every other page in this package renders in: the
// caution and the hint come from that catalog, and no raw key leaks.
func TestRender_AdminSettingsGeneralRegistrationEmailStringsInPtBR(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsGeneral{SelfRegistrationEnabled: true,
			SelfRegistrationRequiresEmailVerification: true, PasswordPolicy: "low"},
	}, "pt-BR", false)

	assert.Contains(t, html.UnescapeString(out), "O e-mail não está configurado, então ninguém consegue se cadastrar")
	assert.Contains(t, html.UnescapeString(out), "Isso exige o e-mail configurado.")
	assert.NotContains(t, out, "adminconsole.admin_settings.general.")
}

// accountDeletionBoxRe matches the "Let users delete their own account" checkbox.
var accountDeletionBoxRe = regexp.MustCompile(`<input type="checkbox" id="accountDeletionEnabled"[^>]*>`)

// Account deletion is a section of its own, right after Registration and before the OAuth2 flows,
// with the one checkbox "Let users delete their own account" and its hint, ticked as stored (#783
// decisions 5 and 9).
func TestRender_AdminSettingsGeneralShowsAccountDeletionAfterRegistration(t *testing.T) {
	for _, stored := range []bool{true, false} {
		out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "low", AccountDeletionEnabled: stored},
		}, "en", true)
		text := html.UnescapeString(out)

		registration := strings.Index(out, `<input type="checkbox" id="dynamicClientRegistrationEnabled"`)
		section := strings.Index(out, `<h2 class="panel-title">Account deletion</h2>`)
		flows := strings.Index(out, `<h2 class="panel-title">OAuth2 flows</h2>`)
		require.NotEqual(t, -1, registration)
		require.NotEqual(t, -1, section, "the section is titled Account deletion")
		require.NotEqual(t, -1, flows)
		assert.Less(t, registration, section, "the section follows Registration")
		assert.Less(t, section, flows, "the section comes before the OAuth2 flows")

		box := accountDeletionBoxRe.FindString(out)
		require.NotEmpty(t, box)
		assert.Less(t, section, strings.Index(out, box))
		assert.Less(t, strings.Index(out, box), flows)
		assert.Contains(t, box, `name="accountDeletionEnabled"`)
		assert.Contains(t, box, `aria-labelledby="accountDeletionLabel"`)
		assert.Contains(t, box, `aria-describedby="accountDeletionHint"`)
		assert.Equal(t, stored, strings.Contains(box, " checked"), "stored %v", stored)
		assert.Contains(t, text, `<span class="choice-label" id="accountDeletionLabel">Let users delete their own account</span>`)
		assert.Contains(t, text, `<span class="field-hint" id="accountDeletionHint">Users delete their account from their account pages, with their password and, when two-factor authentication is on, a code. You can delete any user either way.</span>`)
	}
}

// A refusal of the setting draws its message before its help, marks its checkbox invalid, names the
// message first in its description and focuses it, with no top notice (#845).
func TestRender_AdminSettingsGeneralMarksARefusedAccountDeletion(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings":   adminsettingshandlers.SettingsGeneral{PasswordPolicy: "low"},
		"error":      "Choose whether to let users delete their own account.",
		"errorField": "accountDeletionEnabled",
	}, "en", true)

	assert.NotContains(t, out, `id="general-error"`)
	assert.NotContains(t, out, `notice-danger`)
	box := accountDeletionBoxRe.FindString(out)
	require.NotEmpty(t, box)
	assert.Contains(t, box, `aria-labelledby="accountDeletionLabel"`)
	assert.Contains(t, box, `aria-describedby="accountDeletionEnabled-error accountDeletionHint"`)
	assert.Contains(t, box, ` aria-invalid="true" autofocus`)
	assert.Regexp(t, `<span class="choice-label" id="accountDeletionLabel">[^<]*</span>\s*<span class="field-error" id="accountDeletionEnabled-error">Choose whether to let users delete their own account\.</span>\s*<span class="field-hint" id="accountDeletionHint">`, out)
}

var (
	accountHubBoxRe     = regexp.MustCompile(`<input type="checkbox" id="accountHubEnabled"[^>]*>`)
	accountHubWarningRe = regexp.MustCompile(`<div class="notice notice-caution" id="accountHubWarning"[^>]*>`)
)

// Account hub is a section of its own, right after Account deletion and before OAuth2 flows, with
// its checkbox, its warning help text, and a caution notice that starts shown when off (#1276).
func TestRender_AdminSettingsGeneralShowsAccountHubAfterAccountDeletion(t *testing.T) {
	for _, stored := range []bool{true, false} {
		out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "low", AccountHubEnabled: stored},
		}, "en", true)
		text := html.UnescapeString(out)

		deletion := strings.Index(out, `<h2 class="panel-title">Account deletion</h2>`)
		section := strings.Index(out, `<h2 class="panel-title">Account hub</h2>`)
		flows := strings.Index(out, `<h2 class="panel-title">OAuth2 flows</h2>`)
		require.NotEqual(t, -1, deletion)
		require.NotEqual(t, -1, section)
		require.NotEqual(t, -1, flows)
		assert.Less(t, deletion, section)
		assert.Less(t, section, flows)

		box := accountHubBoxRe.FindString(out)
		require.NotEmpty(t, box)
		assert.Contains(t, box, `name="accountHubEnabled"`)
		assert.Contains(t, box, `aria-labelledby="accountHubLabel"`)
		assert.Contains(t, box, `aria-describedby="accountHubHint"`)
		assert.Equal(t, stored, strings.Contains(box, " checked"), "stored %v", stored)
		assert.Contains(t, text, `<span class="choice-label" id="accountHubLabel">Enable Account Hub</span>`)
		assert.Contains(t, text, `off-the-shelf OpenID Connect clients`)
		assert.Contains(t, text, `lost recovery codes`)

		warning := accountHubWarningRe.FindString(out)
		require.NotEmpty(t, warning)
		assert.Equal(t, stored, strings.Contains(warning, " hidden"), "stored %v", stored)
	}
}

// A refusal of accountHubEnabled marks its checkbox invalid and focuses it (#1276).
func TestRender_AdminSettingsGeneralMarksARefusedAccountHub(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings":   adminsettingshandlers.SettingsGeneral{PasswordPolicy: "low"},
		"error":      "Choose whether to enable the Account Hub.",
		"errorField": "accountHubEnabled",
	}, "en", true)

	assert.NotContains(t, out, `id="general-error"`)
	assert.NotContains(t, out, `notice-danger`)
	box := accountHubBoxRe.FindString(out)
	require.NotEmpty(t, box)
	assert.Contains(t, box, `aria-labelledby="accountHubLabel"`)
	assert.Contains(t, box, `aria-describedby="accountHubEnabled-error accountHubHint"`)
	assert.Contains(t, box, ` aria-invalid="true" autofocus`)
	assert.Regexp(t, `<span class="choice-label" id="accountHubLabel">[^<]*</span>\s*<span class="field-error" id="accountHubEnabled-error">Choose whether to enable the Account Hub\.</span>\s*<span class="field-hint" id="accountHubHint">`, out)
}

// The section in Brazilian Portuguese, from that catalog, with no raw key leaking.
func TestRender_AdminSettingsGeneralAccountDeletionInPtBR(t *testing.T) {
	out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "low", AccountDeletionEnabled: true},
	}, "pt-BR", true)
	text := html.UnescapeString(out)

	assert.Contains(t, text, `<h2 class="panel-title">Exclusão de conta</h2>`)
	assert.Contains(t, text, `<span class="choice-label" id="accountDeletionLabel">Permitir que os usuários excluam a própria conta</span>`)
	assert.NotContains(t, out, "adminconsole.admin_settings.general.")
}

// New users is a separate panel on General with the owner's exact English sentence, offering
// eligible role and group checkboxes and its own Save for writers, and identifying the affected
// list on missing-selection or administrative refusals (#1122 decisions 8 and 13).
func TestRender_AdminSettingsGeneralNewUsersPanel(t *testing.T) {
	const exactLead = "Each new user gets these when their account is created. Changing this list doesn't change the users you already have."

	t.Run("writer form renders pickers, hidden expectations, separate Save, and exact sentence", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings":       adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
			"storedSettings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
			"newUserDefaultRoleChoices": []adminsettingshandlers.NewUserDefaultChoice{
				{ID: 10, Identifier: "customer", Description: "Standard customer\n\nWeb & <self>\r\nTier 1\rSupport", Selected: true},
				{ID: 20, Identifier: "viewer", Selected: false},
			},
			"newUserDefaultGroupChoices": []adminsettingshandlers.NewUserDefaultChoice{
				{ID: 30, Identifier: "everyone", Description: "All users\n\nDefault & <new>\r\nActive\rVerified", Selected: false},
				{ID: 40, Identifier: "support", Selected: true},
			},
			"expectedDefaultRoleIds":  []int64{10},
			"expectedDefaultGroupIds": []int64{40},
			"newUserDefaultsSaved":    true,
		}, "en", true)
		text := html.UnescapeString(out)

		assert.Contains(t, out, `action="/admin/settings/general"`)
		assert.Contains(t, out, `id="btnSave"`)
		assert.Contains(t, out, `<form class="panel mt-6" id="formNewUserDefaults" method="post" action="/admin/settings/new-user-defaults" novalidate>`)
		assert.Contains(t, out, `id="btnSaveNewUserDefaults"`)
		assert.Contains(t, text, `<h2 class="panel-title" id="newUsersTitle">New users</h2>`)
		assert.Contains(t, text, exactLead)
		assert.Contains(t, text, "New-user defaults saved.")
		assert.Contains(t, out, `<input type="hidden" name="expectedRoleId" value="10">`)
		assert.Contains(t, out, `<input type="hidden" name="expectedGroupId" value="40">`)
		assertCheckRow(t, out, checkRowWant{
			inputID:   "default-role-10",
			name:      "roleId",
			value:     "10",
			checked:   true,
			labelID:   "default-role-10-label",
			labelText: "customer",
			describedBy: []checkRowDescription{{
				id:    "default-role-10-hint",
				class: "field-hint",
				text:  "Standard customer Web & <self> Tier 1 Support",
			}},
		})
		assertHintMultilineDescriptionBDI(t, out, "default-role-10-hint", "Standard customer\n\nWeb & <self>\nTier 1\nSupport")
		assertCheckRow(t, out, checkRowWant{
			inputID:   "default-role-20",
			name:      "roleId",
			value:     "20",
			checked:   false,
			labelID:   "default-role-20-label",
			labelText: "viewer",
		})
		assert.NotContains(t, out, `id="default-role-20-hint"`)

		ptOut := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings":       adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
			"storedSettings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
			"newUserDefaultRoleChoices": []adminsettingshandlers.NewUserDefaultChoice{
				{ID: 3, Identifier: "authserver-user-administrator", Description: "Holds authserver:manage-users", Selected: false},
			},
			"expectedDefaultRoleIds":  []int64{},
			"expectedDefaultGroupIds": []int64{},
		}, "pt-BR", true)
		assertCheckRow(t, ptOut, checkRowWant{
			inputID:   "default-role-3",
			name:      "roleId",
			value:     "3",
			checked:   false,
			labelID:   "default-role-3-label",
			labelText: "authserver-user-administrator",
			describedBy: []checkRowDescription{{
				id:    "default-role-3-hint",
				class: "field-hint",
				text:  "Holds authserver:manage-users",
			}},
		})
		assertCheckRow(t, out, checkRowWant{
			inputID:   "default-group-30",
			name:      "groupId",
			value:     "30",
			checked:   false,
			labelID:   "default-group-30-label",
			labelText: "everyone",
			describedBy: []checkRowDescription{{
				id:    "default-group-30-hint",
				class: "field-hint",
				text:  "All users Default & <new> Active Verified",
			}},
		})
		assertHintMultilineDescriptionBDI(t, out, "default-group-30-hint", "All users\n\nDefault & <new>\nActive\nVerified")
		assertCheckRow(t, out, checkRowWant{
			inputID:   "default-group-40",
			name:      "groupId",
			value:     "40",
			checked:   true,
			labelID:   "default-group-40-label",
			labelText: "support",
		})
		assert.NotContains(t, out, `id="default-group-40-hint"`)
		assert.Contains(t, out, `<bdi dir="ltr">customer</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">viewer</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">everyone</bdi>`)
		assert.Contains(t, out, `<bdi dir="ltr">support</bdi>`)
		assert.NotContains(t, out, "adminconsole.admin_settings.general.")
	})

	t.Run("missing role and missing group refusals identify the affected fieldset", func(t *testing.T) {
		for _, tc := range []struct {
			field   string
			other   string
			message string
		}{
			{
				field:   "newUserDefaultRoles",
				other:   "newUserDefaultGroups",
				message: "One or more selected roles were not found.",
			},
			{
				field:   "newUserDefaultGroups",
				other:   "newUserDefaultRoles",
				message: "One or more selected groups were not found.",
			},
		} {
			t.Run(tc.field, func(t *testing.T) {
				out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
					"settings":       adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
					"storedSettings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
					"newUserDefaultRoleChoices": []adminsettingshandlers.NewUserDefaultChoice{
						{ID: 10, Identifier: "customer", Description: "Standard customer", Selected: true},
						{ID: 20, Identifier: "viewer"},
					},
					"newUserDefaultGroupChoices": []adminsettingshandlers.NewUserDefaultChoice{
						{ID: 30, Identifier: "everyone", Description: "All users", Selected: true},
						{ID: 40, Identifier: "support"},
					},
					"newUserDefaultsError":      tc.message,
					"newUserDefaultsErrorField": tc.field,
				}, "en", true)

				assert.NotContains(t, out, `id="new-user-defaults-error"`)
				assert.Contains(t, out, `<fieldset class="min-w-0" id="`+tc.field+`" aria-describedby="`+tc.field+`-error">`)
				assert.Contains(t, out, `<p class="field-error mt-2" id="`+tc.field+`-error">`+tc.message+`</p>`)
				assert.Contains(t, out, `<fieldset class="min-w-0" id="`+tc.other+`">`)
				rolesRefused := tc.field == "newUserDefaultRoles"
				groupsRefused := tc.field == "newUserDefaultGroups"
				assertCheckRow(t, out, checkRowWant{
					inputID:   "default-role-10",
					name:      "roleId",
					value:     "10",
					checked:   true,
					invalid:   rolesRefused,
					autofocus: rolesRefused,
					labelID:   "default-role-10-label",
					labelText: "customer",
					describedBy: []checkRowDescription{{
						id:    "default-role-10-hint",
						class: "field-hint",
						text:  "Standard customer",
					}},
				})
				assertCheckRow(t, out, checkRowWant{
					inputID:   "default-role-20",
					name:      "roleId",
					value:     "20",
					checked:   false,
					invalid:   rolesRefused,
					autofocus: false,
					labelID:   "default-role-20-label",
					labelText: "viewer",
				})
				assertCheckRow(t, out, checkRowWant{
					inputID:   "default-group-30",
					name:      "groupId",
					value:     "30",
					checked:   true,
					invalid:   groupsRefused,
					autofocus: groupsRefused,
					labelID:   "default-group-30-label",
					labelText: "everyone",
					describedBy: []checkRowDescription{{
						id:    "default-group-30-hint",
						class: "field-hint",
						text:  "All users",
					}},
				})
				assertCheckRow(t, out, checkRowWant{
					inputID:   "default-group-40",
					name:      "groupId",
					value:     "40",
					checked:   false,
					invalid:   groupsRefused,
					autofocus: false,
					labelID:   "default-group-40-label",
					labelText: "support",
				})
				assert.Equal(t, 1, strings.Count(out, `autofocus`))
			})
		}
	})

	t.Run("refused list with no choices left focuses its field-error message", func(t *testing.T) {
		for _, tc := range []struct {
			field   string
			message string
		}{
			{field: "newUserDefaultRoles", message: "One or more selected roles were not found."},
			{field: "newUserDefaultGroups", message: "One or more selected groups were not found."},
		} {
			t.Run(tc.field, func(t *testing.T) {
				out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
					"settings":                  adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
					"storedSettings":            adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
					"newUserDefaultsError":      tc.message,
					"newUserDefaultsErrorField": tc.field,
				}, "en", true)

				assert.NotContains(t, out, `id="new-user-defaults-error"`)
				assert.Contains(t, out, `<fieldset class="min-w-0" id="`+tc.field+`" aria-describedby="`+tc.field+`-error">`)
				assert.Contains(t, out, `<p class="field-error mt-2" id="`+tc.field+`-error" tabindex="-1" autofocus>`+tc.message+`</p>`)
				assert.Equal(t, 1, strings.Count(out, `autofocus`))
			})
		}
	})

	t.Run("conflict refusal draws top notice on New users form without marking fieldsets invalid", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings":       adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
			"storedSettings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
			"newUserDefaultRoleChoices": []adminsettingshandlers.NewUserDefaultChoice{
				{ID: 10, Identifier: "customer", Selected: true},
			},
			"newUserDefaultsError":      "The list was changed by another save after it was loaded.",
			"newUserDefaultsErrorField": "",
		}, "en", true)

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="new-user-defaults-error" tabindex="-1" autofocus>`)
		assert.Contains(t, out, `The list was changed by another save after it was loaded.`)
		assert.NotContains(t, out, `aria-invalid="true"`)
		assert.NotContains(t, out, `class="field-error`)
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("pt-BR renders New users without leaking catalog keys", func(t *testing.T) {
		out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
			"settings":       adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
			"storedSettings": adminsettingshandlers.SettingsGeneral{PasswordPolicy: "nist"},
		}, "pt-BR", true)
		assert.NotContains(t, out, "adminconsole.admin_settings.general.")
	})
}

func TestRender_AdminSettingsGeneralCheckboxRowsNameOnlyTheirVisibleLabels(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings adminsettingshandlers.SettingsGeneral
	}{
		{
			name: "registration and flows mixed on",
			settings: adminsettingshandlers.SettingsGeneral{
				PasswordPolicy:                            "nist",
				SelfRegistrationEnabled:                   true,
				SelfRegistrationRequiresEmailVerification: true,
				DynamicClientRegistrationEnabled:          false,
				PKCERequired:                              true,
				ImplicitFlowEnabled:                       false,
				ResourceOwnerPasswordCredentialsEnabled:   true,
			},
		},
		{
			name: "registration off and alternate flow choices",
			settings: adminsettingshandlers.SettingsGeneral{
				PasswordPolicy:                            "nist",
				SelfRegistrationEnabled:                   false,
				SelfRegistrationRequiresEmailVerification: false,
				DynamicClientRegistrationEnabled:          true,
				PKCERequired:                              false,
				ImplicitFlowEnabled:                       true,
				ResourceOwnerPasswordCredentialsEnabled:   false,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPageIn(t, "/admin_settings_general.html", map[string]interface{}{
				"settings":       tc.settings,
				"storedSettings": tc.settings,
			}, "en", true)

			assertCheckRow(t, out, checkRowWant{
				inputID:   "selfRegistrationEnabled",
				name:      "selfRegistrationEnabled",
				checked:   tc.settings.SelfRegistrationEnabled,
				labelID:   "selfRegistrationEnabledLabel",
				labelText: "User registration",
				describedBy: []checkRowDescription{{
					id:    "selfRegistrationHint",
					class: "field-hint",
					text:  `The sign-in page offers "Create an account", so people can register themselves. Turned off, only administrators create users.`,
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "selfRegistrationRequiresEmailVerification",
				name:      "selfRegistrationRequiresEmailVerification",
				checked:   tc.settings.SelfRegistrationRequiresEmailVerification,
				labelID:   "selfRegistrationRequiresEmailVerificationLabel",
				labelText: "Require email verification",
				describedBy: []checkRowDescription{{
					id:    "emailVerificationHint",
					class: "field-hint",
					text:  "A new account is activated through a link sent to its email address. This needs email set up.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "dynamicClientRegistrationEnabled",
				name:      "dynamicClientRegistrationEnabled",
				checked:   tc.settings.DynamicClientRegistrationEnabled,
				labelID:   "dynamicClientRegistrationEnabledLabel",
				labelText: "Dynamic client registration",
				describedBy: []checkRowDescription{{
					id:    "dynamicClientRegistrationHint",
					class: "field-hint",
					text:  "Clients can register themselves at /connect/register (RFC 7591), which the discovery document then advertises. Useful for MCP and other integrations that register as they run.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "pkceRequired",
				name:      "pkceRequired",
				checked:   tc.settings.PKCERequired,
				labelID:   "pkceRequiredLabel",
				labelText: "Require PKCE",
				describedBy: []checkRowDescription{{
					id:    "pkceHint",
					class: "field-hint",
					text:  "Confidential clients using the authorization code flow must send PKCE, as OAuth 2.1 recommends. Public clients always must.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "implicitFlowEnabled",
				name:      "implicitFlowEnabled",
				checked:   tc.settings.ImplicitFlowEnabled,
				labelID:   "implicitFlowEnabledLabel",
				labelText: "Implicit flow",
				describedBy: []checkRowDescription{{
					id:    "implicitFlowHint",
					class: "field-hint",
					text:  "Returns tokens straight from the authorization endpoint (RFC 6749 section 4.2). Deprecated in OAuth 2.1.",
				}},
			})
			assertCheckRow(t, out, checkRowWant{
				inputID:   "ropcFlowEnabled",
				name:      "ropcFlowEnabled",
				checked:   tc.settings.ResourceOwnerPasswordCredentialsEnabled,
				labelID:   "ropcFlowEnabledLabel",
				labelText: "Resource Owner Password Credentials (ROPC)",
				describedBy: []checkRowDescription{{
					id:    "ropcFlowHint",
					class: "field-hint",
					text:  "The client sends the user's username and password itself to get tokens (RFC 6749 section 4.3). Deprecated in OAuth 2.1.",
				}},
			})
		})
	}
}
