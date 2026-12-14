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

// passwordInputRe matches the password box, whatever order its attributes come in.
var passwordInputRe = regexp.MustCompile(`<input[^>]* id="password"[^>]*>`)

// clearCheckboxRe matches the removal checkbox.
var clearCheckboxRe = regexp.MustCompile(`<input[^>]* id="clearSmtpPassword"[^>]*>`)

// The email settings page says what will happen to the password before a save: a badge saying
// whether one is saved, the placeholder saying an empty box keeps it, and the removal checkbox,
// offered only when there is something to remove. The saved host goes into the page for the
// host-change warning to compare against (#410 decision 3). Rendered in pt-BR, like every page in
// this package, so a string missing from that catalog shows as a raw key.
func TestRender_AdminSettingsEmailWithASavedPassword(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_email.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsEmailGet{
			SMTPEnabled: true, SMTPHost: "smtp.example.com", SMTPPort: 587, SMTPEncryption: "starttls",
			HasSMTPPassword: true, SavedSMTPHost: "smtp.example.com",
		},
	})

	assert.Contains(t, out, `<span class="tag tag-positive -my-0.5">Salva</span>`, "the Saved tag")
	assert.NotContains(t, out, ">Não definida</span>")
	assert.Contains(t, out, "A senha salva nunca é exibida.", "the hint")

	box := passwordInputRe.FindString(out)
	require.NotEmpty(t, box, "the password box is rendered")
	assert.Contains(t, box, `placeholder="Deixe vazio para manter a senha salva"`)
	assert.Contains(t, box, `value=""`, "the box is empty on load")

	checkbox := clearCheckboxRe.FindString(out)
	require.NotEmpty(t, checkbox, "the removal is offered")
	assertCheckRow(t, out, checkRowWant{
		inputID:   "smtpEnabled",
		name:      "smtpEnabled",
		checked:   true,
		labelID:   "smtpEnabledLabel",
		labelText: "Enviar e-mail",
		describedBy: []checkRowDescription{{
			id:    "smtpEnabledHint",
			class: "field-hint",
			text:  "O servidor de autenticação envia os e-mails de redefinição de senha, de verificação de e-mail e de cadastro pelo servidor SMTP abaixo, e os avisos de que o endereço de e-mail, a senha, a autenticação de dois fatores ou os códigos de recuperação de uma conta foram alterados, ou de que um código de recuperação foi usado para entrar.",
		}},
	})
	assertCheckRow(t, out, checkRowWant{
		inputID:   "clearSmtpPassword",
		name:      "clearSmtpPassword",
		checked:   false,
		labelID:   "clearSmtpPasswordLabel",
		labelText: "Remover senha salva",
	})

	assert.Contains(t, out, `name="hasSmtpPassword" value="true"`)
	assert.Contains(t, out, `name="savedHostOrIP" value="smtp.example.com"`)
	assert.Contains(t, out, "Você alterou o host", "the host-change caution is rendered, hidden until the host changes")
	assert.Regexp(t, `<div class="notice notice-caution" id="hostChangeWarning" hidden>`, out)
}

func TestRender_AdminSettingsEmailWithNoSavedPassword(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_email.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsEmailGet{
			SMTPEnabled: true, SMTPHost: "smtp.example.com", SMTPPort: 587, SMTPEncryption: "starttls",
			SavedSMTPHost: "smtp.example.com",
		},
	})

	assert.Contains(t, out, `<span class="tag -my-0.5">Não definida</span>`, "the Not set tag")
	assert.NotContains(t, out, ">Salva</span>")

	box := passwordInputRe.FindString(out)
	require.NotEmpty(t, box, "the password box is rendered")
	assert.NotContains(t, box, "placeholder=", "there is no saved password to keep")
	assert.Empty(t, clearCheckboxRe.FindString(out), "there is nothing to remove")
	assert.NotContains(t, out, `id="clearSmtpPasswordLabel"`, "there is nothing to remove")
	assert.Contains(t, out, `name="hasSmtpPassword" value=""`)
}

// After a refused save the page comes back as it was submitted: the typed password in its box, the
// removal ticked if it was, the badge and the saved host as they were (#410 decision 3).
func TestRender_AdminSettingsEmailRedrawnAfterARefusedSave(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_email.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsEmailPost{
			SMTPEnabled: true, SMTPHost: "smtp.other.example", SMTPPort: "587", SMTPEncryption: "starttls",
			SMTPPassword: "typed-secret", HasSMTPPassword: true, SavedSMTPHost: "smtp.example.com",
			ClearSMTPPassword: true,
		},
		"error": "Enter the SMTP password again.",
	})

	assert.Contains(t, out, "Enter the SMTP password again.")
	assert.Contains(t, out, ">Salva</span>")
	assert.Contains(t, passwordInputRe.FindString(out), `value="typed-secret"`)
	assertCheckRow(t, out, checkRowWant{
		inputID:   "clearSmtpPassword",
		name:      "clearSmtpPassword",
		checked:   true,
		labelID:   "clearSmtpPasswordLabel",
		labelText: "Remover senha salva",
	})
	assert.Contains(t, out, `name="hostOrIP" value="smtp.other.example"`)
	assert.Contains(t, out, `name="savedHostOrIP" value="smtp.example.com"`)
}

// With email off, the server's three sections start hidden, and turning email off asks first
// against email as stored, which the saved host says: on here, so unticking asks.
func TestRender_AdminSettingsEmailHidesTheServerWhileOffAndAsksBeforeTurningItOff(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		out := renderMenuPage(t, "/admin_settings_email.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsEmailGet{SMTPEnabled: enabled, SMTPHost: "smtp.example.com",
				SavedSMTPHost: "smtp.example.com", SMTPEncryption: "starttls"},
		})

		sections := regexp.MustCompile(`<div class="panel-body stacked" data-smtp-section( hidden)?>`).FindAllStringSubmatch(out, -1)
		require.Len(t, sections, 3, "enabled: %v", enabled)
		for _, section := range sections {
			assert.Equal(t, !enabled, section[1] != "", "enabled: %v", enabled)
		}
		box := regexp.MustCompile(`<input type="checkbox" id="smtpEnabled"[^>]*>`).FindString(out)
		require.NotEmpty(t, box)
		assert.Contains(t, box, `data-confirm-when="unchecked" data-stored-checked="true"`)
		assertCheckRow(t, out, checkRowWant{
			inputID:   "smtpEnabled",
			name:      "smtpEnabled",
			checked:   enabled,
			labelID:   "smtpEnabledLabel",
			labelText: "Enviar e-mail",
			describedBy: []checkRowDescription{{
				id:    "smtpEnabledHint",
				class: "field-hint",
				text:  "O servidor de autenticação envia os e-mails de redefinição de senha, de verificação de e-mail e de cadastro pelo servidor SMTP abaixo, e os avisos de que o endereço de e-mail, a senha, a autenticação de dois fatores ou os códigos de recuperação de uma conta foram alterados, ou de que um código de recuperação foi usado para entrar.",
			}},
		})
	}
	assert.Contains(t, renderMenuPage(t, "/admin_settings_email.html", map[string]interface{}{
		"settings": adminsettingshandlers.SettingsEmailGet{SMTPEncryption: "none"},
	}), `data-stored-checked="false"`, "with nothing saved, unticking has nothing to clear")
}

// A refusal about a field draws its message directly under that field (after the input-row for
// password, before any help), names the message first in aria-describedby, marks the field invalid
// and focuses it, with no top notice; a refusal naming no field keeps #email-error at the top and
// marks nothing (#845).
func TestRender_AdminSettingsEmailMarksTheRefusedField(t *testing.T) {
	for _, tc := range []struct {
		name           string
		field          string
		hasPassword    bool
		controlPattern string
		afterPattern   string
	}{
		{
			name:           "hostOrIP",
			field:          "hostOrIP",
			controlPattern: `<input class="control" id="hostOrIP"[^>]* aria-describedby="hostOrIP-error" aria-invalid="true" autofocus>`,
			afterPattern:   `<input id="savedHostOrIP"`,
		},
		{
			name:           "port",
			field:          "port",
			controlPattern: `<input class="control" id="port"[^>]* aria-describedby="port-error" aria-invalid="true" autofocus>`,
			afterPattern:   `</div>`,
		},
		{
			name:           "smtpEncryption",
			field:          "smtpEncryption",
			controlPattern: `<select class="control" id="smtpEncryption"[^>]* aria-describedby="smtpEncryption-error encryptionHint" aria-invalid="true" autofocus>[\s\S]*?</select>`,
			afterPattern:   `<p class="field-hint" id="encryptionHint">`,
		},
		{
			name:           "username",
			field:          "username",
			controlPattern: `<input class="control" id="username"[^>]* aria-describedby="username-error" aria-invalid="true" autofocus>`,
			afterPattern:   `</div>`,
		},
		{
			name:           "password with saved password",
			field:          "password",
			hasPassword:    true,
			controlPattern: `<input class="control" id="password"[^>]* aria-describedby="password-error passwordHint" aria-invalid="true" autofocus>[\s\S]*?</div>`,
			afterPattern:   `<input id="hasSmtpPassword"[^>]*>\s*<p class="field-hint" id="passwordHint">`,
		},
		{
			name:           "password without saved password",
			field:          "password",
			hasPassword:    false,
			controlPattern: `<input class="control" id="password"[^>]* aria-describedby="password-error" aria-invalid="true" autofocus>[\s\S]*?</div>`,
			afterPattern:   `<input id="hasSmtpPassword"`,
		},
		{
			name:           "fromName",
			field:          "fromName",
			controlPattern: `<input class="control" id="fromName"[^>]* aria-describedby="fromName-error" aria-invalid="true" autofocus>`,
			afterPattern:   `</div>`,
		},
		{
			name:           "fromEmail",
			field:          "fromEmail",
			controlPattern: `<input class="control" id="fromEmail"[^>]* aria-describedby="fromEmail-error" aria-invalid="true" autofocus>`,
			afterPattern:   `</div>`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := renderMenuPage(t, "/admin_settings_email.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsEmailPost{
					SMTPEnabled: true, SMTPHost: "smtp.example.com", SMTPPort: "99999",
					SMTPEncryption: "starttls", SavedSMTPHost: "smtp.example.com",
					HasSMTPPassword: tc.hasPassword,
				},
				"error":      "Refused & <bad>.",
				"errorField": tc.field,
			})

			assert.NotContains(t, out, `id="email-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, tc.controlPattern+`\s*<p class="field-error" id="`+tc.field+`-error">Refused &amp; &lt;bad&gt;\.</p>\s*`+tc.afterPattern, out)
			assert.Equal(t, 1, strings.Count(out, "Refused &amp; &lt;bad&gt;."))
			assert.Equal(t, 1, strings.Count(out, `autofocus`), "one field is focused")
		})
	}

	t.Run("no field", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_settings_email.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsEmailPost{
				SMTPEnabled: true, SMTPHost: "smtp.example.com", SMTPPort: "587",
				SMTPEncryption: "starttls", SavedSMTPHost: "smtp.example.com",
			},
			"error":      "Too many requests.",
			"errorField": "",
		})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="email-error">`)
		assert.Contains(t, out, `<p>Too many requests.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}

// A test email refusal about the destination address draws its message directly under the input,
// before its hint, with no top notice; a send failure naming no field keeps #sendtest-error at the
// top and marks nothing (#845).
func TestRender_AdminSettingsEmailSendTestRefusal(t *testing.T) {
	t.Run("refused address", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_settings_email_sendtest.html", map[string]interface{}{
			"smtpEnabled":      true,
			"destinationEmail": "not-an-email",
			"error":            "Informe um endereço de e-mail válido.",
			"errorField":       "destinationEmail",
		})

		assert.NotContains(t, out, `id="sendtest-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Regexp(t, `<input class="control" id="destinationEmail"[^>]* aria-describedby="destinationEmail-error destinationHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="destinationEmail-error">Informe um endereço de e-mail válido\.</p>\s*<p class="field-hint" id="destinationHint">`, out)
		assert.Equal(t, 1, strings.Count(out, "Informe um endereço de e-mail válido."))
		assert.Equal(t, 1, strings.Count(out, `autofocus`))
	})

	t.Run("send failure with no field", func(t *testing.T) {
		out := renderMenuPage(t, "/admin_settings_email_sendtest.html", map[string]interface{}{
			"smtpEnabled":      true,
			"destinationEmail": "ana@example.com",
			"error":            "O servidor SMTP recusou a mensagem.",
			"errorField":       "",
		})

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="sendtest-error">`)
		assert.Contains(t, out, `<p>O servidor SMTP recusou a mensagem.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})
}

// A sent test email is said with the address it went to, which came from the form, so it is
// escaped like any other value.
func TestRender_AdminSettingsEmailSendTestNamesTheAddress(t *testing.T) {
	out := renderMenuPage(t, "/admin_settings_email_sendtest.html", map[string]interface{}{
		"smtpEnabled": true,
		"sentTo":      `ana+"><b>x</b>@example.com`,
	})

	assert.Contains(t, out, `E-mail de teste enviado para ana&#43;&#34;&gt;&lt;b&gt;x&lt;/b&gt;@example.com.`)
	assert.NotContains(t, out, "<b>x</b>")
}

// encryptionOptionRe matches each option of the encryption select: its value, whether it is
// selected, and its label.
var encryptionOptionRe = regexp.MustCompile(`<option value="([a-z]*)"( selected)?>([^<]*)</option>`)

// encryptionNoneNoticeRe matches the notice STARTTLS if available shows, and whether it is hidden.
var encryptionNoneNoticeRe = regexp.MustCompile(`<div class="notice notice-caution" id="encryptionNoneNotice"( hidden)?>`)

const (
	encryptionHintEN = "SSL/TLS usually runs on port 465, and STARTTLS on 587. With STARTTLS if available, " +
		"a password is sent only to a server on this machine."
	encryptionNoneNoticeEN = "Emails are encrypted only if the SMTP server offers STARTTLS with a certificate the auth " +
		"server trusts. Otherwise they're sent unencrypted, password reset and verification links included, and anyone " +
		"on the network can force that. Choose this only for a server on this machine or on a network you trust."
	sentUnencryptedEN = "It was sent unencrypted: the SMTP server didn't offer STARTTLS, or the upgrade to TLS " +
		"failed. The auth server's log has the reason."
)

// The encryption select names each option by what it does, strongest first, with the mode the
// page was given selected; its hint says what STARTTLS if available does with a password, and the
// notice about it is rendered, shown only while it is selected (#718 decisions 5 and 16).
func TestRender_AdminSettingsEmailNamesEachEncryptionOptionByWhatItDoes(t *testing.T) {
	// Each option is its value and its label.
	wantOptions := [][2]string{{"ssltls", "SSL/TLS"}, {"starttls", "STARTTLS"}, {"none", "STARTTLS if available"}}

	for _, mode := range []string{"ssltls", "starttls", "none"} {
		t.Run(mode, func(t *testing.T) {
			raw := renderMenuPageIn(t, "/admin_settings_email.html", map[string]interface{}{
				"settings": adminsettingshandlers.SettingsEmailGet{SMTPEnabled: true, SMTPHost: "smtp.example.com",
					SMTPPort: 587, SMTPEncryption: mode, SavedSMTPHost: "smtp.example.com"},
			}, "en", true)
			out := html.UnescapeString(raw)

			var gotOptions [][2]string
			var selected []string
			for _, m := range encryptionOptionRe.FindAllStringSubmatch(out, -1) {
				gotOptions = append(gotOptions, [2]string{m[1], m[3]})
				if m[2] != "" {
					selected = append(selected, m[1])
				}
			}
			assert.Equal(t, wantOptions, gotOptions, "the options, strongest first")
			assert.Equal(t, []string{mode}, selected, "the mode given is the one selected")

			assert.Contains(t, out, `<p class="field-hint" id="encryptionHint">`+encryptionHintEN+`</p>`)

			notice := encryptionNoneNoticeRe.FindStringSubmatch(raw)
			require.NotNil(t, notice, "the notice is rendered whatever the mode, for the script to show")
			assert.Equal(t, mode != "none", notice[1] != "", "hidden unless STARTTLS if available is selected")
			assert.Contains(t, out, "<p>"+encryptionNoneNoticeEN+"</p>")
		})
	}
}

// The notice and the hint are in every catalog: rendered in each, the page shows no raw key.
func TestRender_AdminSettingsEmailEncryptionTextsAreInEveryCatalog(t *testing.T) {
	for _, locale := range []string{"en", "pt-BR", "es", "fr", "de", "it", "id", "pl", "ru", "sw", "hi", "ar", "ja", "ko", "zh-Hans"} {
		out := renderMenuPageIn(t, "/admin_settings_email.html", map[string]interface{}{
			"settings": adminsettingshandlers.SettingsEmailGet{SMTPEnabled: true, SMTPEncryption: "none"},
		}, locale, true)
		assert.NotContains(t, out, "adminconsole.admin_settings.email.", locale)

		sent := renderMenuPageIn(t, "/admin_settings_email_sendtest.html", map[string]interface{}{
			"smtpEnabled": true, "sentTo": "ana@example.com", "sentUnencrypted": true,
		}, locale, true)
		assert.NotContains(t, sent, "adminconsole.admin_settings.email_sendtest.", locale)
	}
}

// A test email the auth server sent unencrypted is said so after the address it went to; one sent
// encrypted reads as before (#718 decision 16).
func TestRender_AdminSettingsEmailSendTestSaysWhenItWentUnencrypted(t *testing.T) {
	for _, unencrypted := range []bool{true, false} {
		out := html.UnescapeString(renderMenuPageIn(t, "/admin_settings_email_sendtest.html", map[string]interface{}{
			"smtpEnabled": true, "sentTo": "ana@example.com", "sentUnencrypted": unencrypted,
		}, "en", true))

		if unencrypted {
			assert.Contains(t, out, `<p class="break-words">Test email sent to ana@example.com. `+sentUnencryptedEN+`</p>`)
		} else {
			assert.Contains(t, out, `<p class="break-words">Test email sent to ana@example.com.</p>`)
			assert.NotContains(t, out, "sent unencrypted")
		}
	}
}
