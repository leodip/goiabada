package renderintegration

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/leodip/goiabada/adminconsole/internal/apiclient"
	"github.com/leodip/goiabada/adminconsole/internal/handlers/adminsettingshandlers"
	"github.com/leodip/goiabada/adminconsole/internal/handlertest"
	"github.com/leodip/goiabada/adminconsole/internal/oauthclient"
	"github.com/leodip/goiabada/adminconsole/internal/render"
	"github.com/leodip/goiabada/adminconsole/internal/sessionkeys"
	web "github.com/leodip/goiabada/adminconsole/web"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/oauth"
	"github.com/leodip/goiabada/core/sessionstore"
	"github.com/leodip/goiabada/core/sessionstore/sessiontest"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Email templates tab (#818 decision 14), drawn by the real handlers, templates, funcmap and
// layout, in pt-BR, from the DTOs the API client hands the handlers.

// emailTemplatesAPI is the auth server as the email templates pages reach it: the list, one email,
// and a save it refuses.
type emailTemplatesAPI struct {
	list    []api.EmailTemplateSummaryResponse
	email   *api.EmailTemplateResponse
	refusal error
}

func (a *emailTemplatesAPI) GetEmailTemplates(context.Context, string) ([]api.EmailTemplateSummaryResponse, error) {
	return a.list, nil
}

func (a *emailTemplatesAPI) GetEmailTemplate(context.Context, string, string) (*api.EmailTemplateResponse, error) {
	return a.email, nil
}

func (a *emailTemplatesAPI) SaveEmailTemplate(context.Context, string, string, string,
	*api.SaveEmailTemplateRequest) (*api.EmailTemplateLanguageResponse, error) {
	return nil, a.refusal
}

func (a *emailTemplatesAPI) ResetEmailTemplate(context.Context, string, string, string) error {
	return a.refusal
}

func (a *emailTemplatesAPI) GetAllBrands(context.Context, string) ([]api.BrandResponse, error) {
	return []api.BrandResponse{{ID: 1, Name: "Goiabada", IsDefault: true}, {ID: 4, Name: "Acme <Corp>"}}, nil
}

func emailTemplatesStore(t *testing.T) sessionstore.Store {
	t.Helper()
	store, err := sessionstore.NewServerSideStore(sessiontest.NewMemoryBackend(), sessionkeys.JWT, false,
		sessionstore.BrowserSessionCookie, sessionstore.KeyPair{
			AuthenticationKey: []byte("12345678901234567890123456789012"),
			EncryptionKey:     []byte("abcdefghijklmnopqrstuvwxyz123456"),
		}, nil)
	require.NoError(t, err)
	return store
}

// summary is one email as the list gives it, every language at the built-in text but those named.
func summary(id string, statuses map[string]string) api.EmailTemplateSummaryResponse {
	s := api.EmailTemplateSummaryResponse{ID: id}
	for _, tag := range []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"} {
		status := "default"
		if named, ok := statuses[tag]; ok {
			status = named
		}
		s.Languages = append(s.Languages, api.EmailTemplateLanguageStatusResponse{Language: tag, Status: status})
	}
	return s
}

// The built-in emails as the API lists them.
func allEmailSummaries() []api.EmailTemplateSummaryResponse {
	ids := []string{"password_reset_link", "activation_link", "welcome", "registration_existing_account", "new_user_setup",
		"verification_code", "test", "email_address_changed", "username_changed", "password_changed", "password_changed_by_administrator",
		"password_reset", "otp_enabled", "otp_disabled", "otp_disabled_by_administrator", "otp_lockout",
		"recovery_code_used", "recovery_codes_created", "recovery_codes_removed",
		"recovery_codes_removed_by_administrator", "recovery_codes_lockout", "recovery_codes_replaced", "account_deleted", "account_deleted_by_administrator"}
	list := make([]api.EmailTemplateSummaryResponse, 0, len(ids))
	for _, id := range ids {
		switch id {
		case "password_reset_link":
			list = append(list, summary(id, map[string]string{"fr": "edited", "pt-BR": "invalid"}))
		case "welcome":
			list = append(list, summary(id, map[string]string{"de": "edited"}))
		default:
			list = append(list, summary(id, nil))
		}
	}
	return list
}

// rowOf answers the table row whose first cell links to the email named.
func rowOf(t *testing.T, out, email string) string {
	t.Helper()
	row := regexp.MustCompile(`(?s)<tr>\s*<td[^>]*>\s*<a class="text-link" href="/admin/settings/email/templates/` +
		regexp.QuoteMeta(email) + `">.*?</tr>`).FindString(out)
	require.NotEmpty(t, row, "a row links to %s", email)
	return row
}

// The list is the third tab under Email: a sentence above it naming no count of the built-in
// languages (#668 decision 3), the built-in emails in their six groups, each named, with the sentence
// saying when it is sent, a tag for each edited language and "Needs attention" for an invalid one,
// and the link to Branding for how they look.
func TestRender_AdminSettingsEmailTemplates(t *testing.T) {
	out := servePage(t, adminsettingshandlers.HandleEmailTemplatesGet(sharedRenderer,
		&emailTemplatesAPI{list: allEmailSummaries()}), http.MethodGet, "/admin/settings/email/templates")

	assert.Contains(t, out, `<a class="tab-item" href="/admin/settings/email">Configuração</a>`)
	assert.Contains(t, out, `<a class="tab-item" href="/admin/settings/email/send-test-email">Enviar e-mail de teste</a>`)
	assert.Contains(t, out, `<a class="tab-item" href="/admin/settings/email/templates" aria-current="page">Modelos de e-mail</a>`)
	assert.Contains(t, out, `href="/admin/settings/email" aria-current="page"`, "the sidebar marks Email")
	assert.Contains(t, out, `<a class="text-link" href="/admin/settings/branding">Ir para Marca</a>`)
	assert.Contains(t, out, "<p>O que cada e-mail diz, em cada idioma integrado. Um idioma sem edição é enviado com o texto integrado do Goiabada.</p>")

	var headings []string
	for _, m := range regexp.MustCompile(`<h2 class="panel-title" id="emailGroup-[a-z_]+">([^<]+)</h2>`).FindAllStringSubmatch(out, -1) {
		headings = append(headings, m[1])
	}
	assert.Equal(t, []string{"Cadastro", "Senha", "Verificação de e-mail", "Autenticação de dois fatores", "Conta", "E-mail de teste"}, headings)
	assert.Equal(t, 24, strings.Count(out, `<a class="text-link" href="/admin/settings/email/templates/`), "every email is listed once")

	reset := rowOf(t, out, "password_reset_link")
	assert.Contains(t, reset, ">Link de redefinição de senha</a>")
	assert.Contains(t, reset, "Enviado quando alguém pede para redefinir uma senha esquecida.")
	assert.Contains(t, reset, `<span class="tag tag-note"><span lang="fr" dir="ltr">français</span> <bdi>(French)</bdi></span>`)
	assert.Contains(t, reset, `<span class="tag tag-caution">português (Brasil) (Portuguese (Brazil)): requer atenção</span>`)
	assert.NotContains(t, reset, "English", "a language at the built-in text has no tag")

	welcome := rowOf(t, out, "welcome")
	assert.Contains(t, welcome, `<span class="tag tag-note"><span lang="de" dir="ltr">Deutsch</span> <bdi>(German)</bdi></span>`)
	assert.NotContains(t, welcome, "tag-caution")

	assert.Contains(t, rowOf(t, out, "recovery_codes_created"),
		"Foi criado um conjunto de códigos de recuperação para uma conta que ainda não tinha nenhum conjunto.")
	assert.Contains(t, rowOf(t, out, "recovery_codes_lockout"),
		"Os códigos de recuperação foram desativados após 100 tentativas consecutivas sem sucesso de entrar com um código de recuperação.")

	removed := rowOf(t, out, "recovery_codes_removed_by_administrator")
	assert.Contains(t, removed, ">Códigos de recuperação removidos por um administrador</a>")
	assert.Contains(t, removed, "Os códigos de recuperação foram removidos após uma alteração feita por um administrador.")

	plain := rowOf(t, out, "otp_lockout")
	assert.Contains(t, plain, ">Autenticador desativado</a>")
	assert.Contains(t, plain, "Texto integrado")
	assert.NotContains(t, plain, `class="tag`)
}

// emailTemplate is the password reset link email as the API reads it: a button, five placeholders,
// French edited and Brazilian Portuguese invalid.
func emailTemplate() *api.EmailTemplateResponse {
	builtIn := api.EmailTemplateTextResponse{Subject: "Redefinição de senha", ButtonLabel: strPtr("Redefinir senha"),
		Body: "Olá {{name}},\n\n{{button}}\n\n{{link}}"}
	language := func(tag, status string) api.EmailTemplateLanguageResponse {
		return api.EmailTemplateLanguageResponse{Language: tag, Status: status, BuiltInText: builtIn, EditorText: builtIn,
			EditedFields: []string{}, Problems: []api.EmailTemplateProblemResponse{}}
	}
	ptBR := language("pt-BR", "invalid")
	ptBR.EditorText = api.EmailTemplateTextResponse{Subject: "Sua senha <b>", ButtonLabel: strPtr("Redefinir"),
		Body: "Olá {{nome}},\n\n<script>alert(1)</script>"}
	ptBR.EditedFields = []string{"subject", "buttonLabel", "body"}
	ptBR.Problems = []api.EmailTemplateProblemResponse{
		{Field: "body", Rule: "unknown_placeholder", Placeholder: "nome", Message: "O corpo usa {{nome}}, que este e-mail não oferece."},
		{Field: "body", Rule: "required_placeholder_missing", Placeholder: "link", Message: "O corpo precisa de {{link}}."},
	}
	return &api.EmailTemplateResponse{
		ID: "password_reset_link", HasButton: true,
		Placeholders: []api.EmailTemplatePlaceholderResponse{
			{Name: "app_name", InSubject: true}, {Name: "name", InSubject: true}, {Name: "link", Required: true},
			{Name: "button"}, {Name: "expiry", InSubject: true},
		},
		Languages: []api.EmailTemplateLanguageResponse{
			language("en", "default"), language("ar", "default"), language("de", "default"), language("es", "default"),
			language("fr", "edited"), language("hi", "default"), language("id", "default"), language("it", "default"),
			language("ja", "default"), language("ko", "default"), language("pl", "default"), ptBR,
			language("ru", "default"), language("sw", "default"), language("zh-Hans", "default"),
		},
	}
}

func strPtr(s string) *string { return &s }

func serveEditor(t *testing.T, apiClient *emailTemplatesAPI, language string, options ...handlertest.Option) string {
	t.Helper()
	options = append([]handlertest.Option{handlertest.WithPathValue("email", apiClient.email.ID),
		handlertest.WithPathValue("language", language)}, options...)
	return servePage(t, adminsettingshandlers.HandleEmailTemplateGet(sharedRenderer,
		emailTemplatesStore(t), apiClient), http.MethodGet, "/admin/settings/email/templates/"+apiClient.email.ID+"/"+language,
		options...)
}

// signedInWithSMTP is a request from an administrator signed in as admin@example.com, to an auth
// server with SMTP on.
func signedInWithSMTP() []handlertest.Option {
	return []handlertest.Option{
		handlertest.WithJWTInfo(oauthclient.JWTInfo{
			TokenResponse: oauth.TokenResponse{
				AccessToken: handlertest.AccessToken,
				Scope:       "openid authserver:manage",
			},
			IDToken: &oauth.JWTToken{Claims: jwt.MapClaims{"email": "admin@example.com"}},
		}),
		handlertest.WithSettings(&api.PublicSettingsResponse{AppName: "Test", SMTPEnabled: true}),
	}
}

// The editor of one language: the email's name and when it is sent, the languages the API answers
// with the edited ones marked, the editor's text in the fields, escaped, a button for each placeholder, the
// required one marked, and the formatting the body takes.
func TestRender_AdminSettingsEmailTemplate(t *testing.T) {
	out := serveEditor(t, &emailTemplatesAPI{email: emailTemplate()}, "fr")

	assert.Contains(t, out, `<h1 class="page-title" id="page-title">Link de redefinição de senha</h1>`)
	assert.Contains(t, out, "Enviado quando alguém pede para redefinir uma senha esquecida.")
	assert.Contains(t, out, `href="/admin/settings/email/templates">`, "the eyebrow links back to the list")
	assert.Contains(t, out, `href="/admin/settings/email" aria-current="page"`, "the sidebar marks Email")

	nav := regexp.MustCompile(`(?s)<nav class="tab-bar" id="emailTemplateLanguages".*?</nav>`).FindString(out)
	require.NotEmpty(t, nav, "the language selector is drawn")
	assert.Contains(t, nav, `aria-label="Idioma"`)
	assert.Equal(t, 15, strings.Count(nav, `class="tab-item"`))
	var tabLanguages []string
	for _, m := range regexp.MustCompile(`href="/admin/settings/email/templates/password_reset_link/([^"]+)"`).FindAllStringSubmatch(nav, -1) {
		tabLanguages = append(tabLanguages, m[1])
	}
	assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"}, tabLanguages)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/id"><span lang="id" dir="ltr">Indonesia</span> <bdi>(Indonesian)</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/pl"><span lang="pl" dir="ltr">polski</span> <bdi>(Polish)</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/ru"><span lang="ru" dir="ltr">русский</span> <bdi>(Russian)</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/sw"><span lang="sw" dir="ltr">Kiswahili</span> <bdi>(Swahili)</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/ja"><span lang="ja" dir="ltr">日本語</span> <bdi>(Japanese)</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/ko"><span lang="ko" dir="ltr">한국어</span> <bdi>(Korean)</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/hi"><span lang="hi" dir="ltr">हिन्दी</span> <bdi>(Hindi)</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/ar"><span lang="ar" dir="rtl">العربية</span> <bdi>(Arabic)</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/zh-Hans"><span lang="zh-Hans" dir="ltr">简体中文</span> <bdi>(Chinese (Simplified))</bdi></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/fr" aria-current="page"><span lang="fr" dir="ltr">français</span> <bdi>(French)</bdi> <span class="tag tag-note">Editado</span></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/pt-BR"><span lang="pt-BR" dir="ltr">português (Brasil)</span> <bdi>(Portuguese (Brazil))</bdi> <span class="tag tag-caution">Requer atenção</span></a>`)
	assert.Contains(t, nav, `href="/admin/settings/email/templates/password_reset_link/en">English</a>`)

	assert.Contains(t, out, `<form class="panel" id="emailTemplateForm" method="post" action="/admin/settings/email/templates/password_reset_link/fr" novalidate>`)
	assert.Regexp(t, `<input class="control" id="subject" type="text" lang="fr" dir="ltr" name="subject" value="Redefinição de senha"`, out)
	assert.Regexp(t, `<input class="control" id="buttonLabel" type="text" lang="fr" dir="ltr" name="buttonLabel" value="Redefinir senha"`, out)
	assert.Contains(t, out, ">Olá {{name}},\n\n{{button}}\n\n{{link}}</textarea>")
	assert.Contains(t, out, `data-placeholder="link" data-in-subject="false"`)
	assert.Contains(t, out, `data-placeholder="app_name" data-in-subject="true"`)
	assert.Equal(t, 5, strings.Count(out, `data-placeholder="`), "a button for each placeholder the email offers")
	assert.Regexp(t, `(?s)data-placeholder="link"[^>]*>\s*<span class="font-mono"><bdi dir="ltr">\{\{link\}\}</bdi></span>\s*<span class="cell-secondary">obrigatório</span>`, out)
	assert.NotRegexp(t, `(?s)data-placeholder="name"[^>]*>\s*<span class="font-mono">\{\{name\}\}</span>\s*<span class="cell-secondary">`, out)
	assert.Contains(t, out, "**negrito**, *itálico*, [texto do link](endereço)")
	assert.Contains(t, out, `src="/static/pages/email-template-editor.js`)
	assert.Contains(t, out, `<script type="application/json" id="emailTemplateSaved">`)

	assert.Contains(t, out, `action="/admin/settings/email/templates/password_reset_link/fr/reset" data-confirm-dialog="confirmReset"`,
		"an edited language can be reset, asked first")
	assert.Contains(t, out, `id="confirmReset_modalDialog"`)
	assert.Contains(t, out, `id="discardChanges_modalDialog"`)
	assert.NotContains(t, out, `id="emailTemplateProblems"`, "a valid edit has no warning")
}

// A language at the built-in text has nothing to reset, and an email without a button no label.
func TestRender_AdminSettingsEmailTemplate_TheBuiltInTextOfAnEmailWithoutAButton(t *testing.T) {
	email := emailTemplate()
	email.ID, email.HasButton = "account_deleted", false
	email.Placeholders = email.Placeholders[:2]
	for i := range email.Languages {
		email.Languages[i].EditorText.ButtonLabel = nil
		email.Languages[i].BuiltInText.ButtonLabel = nil
	}
	out := serveEditor(t, &emailTemplatesAPI{email: email}, "en")

	assert.Contains(t, out, `<h1 class="page-title" id="page-title">Conta excluída</h1>`)
	assert.NotContains(t, out, `id="buttonLabel"`)
	assert.NotContains(t, out, "/reset", "nothing to reset")
	assert.NotContains(t, out, "confirmReset")
}

// An invalid edit opens with the stored edit in the form, escaped, and a warning saying the built-in
// text is being sent and what is wrong, in the words a save would use; the field each problem is
// about is marked.
func TestRender_AdminSettingsEmailTemplate_AnInvalidEditNeedsAttention(t *testing.T) {
	out := serveEditor(t, &emailTemplatesAPI{email: emailTemplate()}, "pt-BR")

	warning := regexp.MustCompile(`(?s)<div class="notice notice-caution" id="emailTemplateProblems">.*?</div>`).FindString(out)
	require.NotEmpty(t, warning, "the warning is drawn")
	assert.Contains(t, warning, "por isso este e-mail está sendo enviado neste idioma com o texto integrado")
	assert.Contains(t, warning, "<li>O corpo usa {{nome}}, que este e-mail não oferece.</li>")
	assert.Contains(t, warning, "<li>O corpo precisa de {{link}}.</li>")

	assert.Contains(t, out, `value="Sua senha &lt;b&gt;"`)
	assert.Contains(t, out, ">Olá {{nome}},\n\n&lt;script&gt;alert(1)&lt;/script&gt;</textarea>")
	assert.Regexp(t, `<textarea[^>]*id="body"[^>]*aria-describedby="emailTemplateProblems bodyHint" aria-invalid="true"`, out)
	assert.NotRegexp(t, `<input[^>]*id="subject"[^>]*aria-invalid`, out, "no problem is about the subject")
	assert.Contains(t, out, `/password_reset_link/pt-BR/reset" data-confirm-dialog="confirmReset"`, "an invalid edit can be reset")
}

// A refused save draws its message directly under the refused field, before its help, marks the
// field invalid, names the message first in aria-describedby and focuses it, with no top notice;
// a refusal naming no field keeps #emailTemplate-error at the top and marks nothing. When an
// already-invalid stored edit has a refused save, the stored-problems caution stays beside the
// refused field's message (#845 decision 11).
func TestRender_AdminSettingsEmailTemplate_ARefusedSave(t *testing.T) {
	for _, tc := range []struct {
		field     string
		pointer   string
		tag       string
		refusal   string
		hintID    string
		submitted url.Values
	}{
		{
			field:     "subject",
			pointer:   "/subject",
			tag:       `<input class="control" id="subject" type="text" lang="fr" dir="ltr" name="subject" value="Clique \{\{link\}\}"[^>]*aria-describedby="subject-error subjectHint" aria-invalid="true" autofocus>`,
			refusal:   "O assunto usa {{link}}, que o assunto não aceita.",
			hintID:    "subjectHint",
			submitted: url.Values{"subject": {"Clique {{link}}"}, "buttonLabel": {"Ir"}, "body": {"Corpo"}},
		},
		{
			field:     "buttonLabel",
			pointer:   "/buttonLabel",
			tag:       `<input class="control" id="buttonLabel" type="text" lang="fr" dir="ltr" name="buttonLabel" value=""[^>]*aria-describedby="buttonLabel-error buttonLabelHint" aria-invalid="true" autofocus>`,
			refusal:   "O rótulo do botão é obrigatório.",
			hintID:    "buttonLabelHint",
			submitted: url.Values{"subject": {"Assunto"}, "buttonLabel": {""}, "body": {"Corpo {{link}}"}},
		},
		{
			field:     "body",
			pointer:   "/body",
			tag:       `<textarea class="control control-mono template-text" id="body" lang="fr" dir="ltr" name="body"[^>]*aria-describedby="body-error bodyHint" aria-invalid="true" autofocus>Corpo</textarea>`,
			refusal:   "O corpo precisa de {{link}}.",
			hintID:    "bodyHint",
			submitted: url.Values{"subject": {"Assunto"}, "buttonLabel": {"Ir"}, "body": {"Corpo"}},
		},
	} {
		t.Run(tc.field, func(t *testing.T) {
			apiClient := &emailTemplatesAPI{email: emailTemplate(), refusal: &apiclient.APIError{
				Code: "handler.email_template.invalid", Message: tc.refusal,
				StatusCode: http.StatusBadRequest, Field: tc.pointer}}

			out := serveRefusal(t, adminsettingshandlers.HandleEmailTemplatePost(render.New(web.TemplateFS(), web.StaticFS()),
				emailTemplatesStore(t), apiClient, nil, "https://console.example"),
				"/admin/settings/email/templates/password_reset_link/fr", tc.submitted,
				handlertest.WithPathValue("email", "password_reset_link"), handlertest.WithPathValue("language", "fr"))

			assert.NotContains(t, out, `id="emailTemplate-error"`)
			assert.NotContains(t, out, `notice-danger`)
			assert.Regexp(t, tc.tag+`\s*<p class="field-error" id="`+tc.field+`-error">`+regexp.QuoteMeta(tc.refusal)+`</p>\s*<p class="field-hint" id="`+tc.hintID+`"`, out)
			assert.Equal(t, 1, strings.Count(out, tc.refusal))
			assert.Equal(t, 1, strings.Count(out, `autofocus`))
		})
	}

	t.Run("no field", func(t *testing.T) {
		apiClient := &emailTemplatesAPI{email: emailTemplate(), refusal: &apiclient.APIError{
			Code: "rate_limit", Message: "ignored", StatusCode: http.StatusTooManyRequests}}

		out := serveRefusal(t, adminsettingshandlers.HandleEmailTemplatePost(render.New(web.TemplateFS(), web.StaticFS()),
			emailTemplatesStore(t), apiClient, nil, "https://console.example"),
			"/admin/settings/email/templates/password_reset_link/fr",
			url.Values{"subject": {"Assunto"}, "buttonLabel": {"Ir"}, "body": {"Corpo {{link}}"}},
			handlertest.WithPathValue("email", "password_reset_link"), handlertest.WithPathValue("language", "fr"))

		assert.Contains(t, out, `<div class="notice notice-danger" role="alert" id="emailTemplate-error">`)
		assert.Contains(t, out, `<p>Chegaram muitas solicitações deste navegador, ou para esta conta, em pouco tempo. Aguarde alguns minutos e tente novamente.</p>`)
		assert.NotContains(t, out, `class="field-error"`)
		assert.NotContains(t, out, `aria-invalid="true"`)
	})

	t.Run("stored invalid edit with refused save keeps warning beside field message", func(t *testing.T) {
		const refusal = "O assunto é obrigatório."
		apiClient := &emailTemplatesAPI{email: emailTemplate(), refusal: &apiclient.APIError{
			Code: "handler.email_template.subject_required", Message: refusal,
			StatusCode: http.StatusBadRequest, Field: "/subject"}}

		out := serveRefusal(t, adminsettingshandlers.HandleEmailTemplatePost(render.New(web.TemplateFS(), web.StaticFS()),
			emailTemplatesStore(t), apiClient, nil, "https://console.example"),
			"/admin/settings/email/templates/password_reset_link/pt-BR",
			url.Values{"subject": {""}, "buttonLabel": {"Redefinir"}, "body": {"Olá {{nome}}"}},
			handlertest.WithPathValue("email", "password_reset_link"), handlertest.WithPathValue("language", "pt-BR"))

		assert.NotContains(t, out, `id="emailTemplate-error"`)
		assert.NotContains(t, out, `notice-danger`)
		assert.Contains(t, out, `<div class="notice notice-caution" id="emailTemplateProblems">`, "the stored-problems warning stays")
		assert.Regexp(t, `<input class="control" id="subject"[^>]*aria-describedby="subject-error subjectHint" aria-invalid="true" autofocus>\s*<p class="field-error" id="subject-error">`+regexp.QuoteMeta(refusal)+`</p>\s*<p class="field-hint" id="subjectHint"`, out)
		assert.NotRegexp(t, `<textarea[^>]*id="body"[^>]*aria-invalid`, out)
	})
}

// The Branding list says the emails are drawn in the brands too, and links to the email templates
// for what they say.
func TestRender_AdminSettingsBranding_LinksToTheEmailTemplates(t *testing.T) {
	out := renderMenuPageAt(t, "/admin/settings/branding", "/admin_settings_branding.html", map[string]interface{}{
		"brands": []adminsettingshandlers.BrandRow{},
	})

	assert.Contains(t, out, "Os e-mails também usam estas marcas")
	assert.Contains(t, out, `<a class="text-link" href="/admin/settings/email/templates">Ir para Modelos de e-mail</a>`)
}

// Beside the form, the preview: its brand selector, the default brand first and each brand by name,
// the subject above the email, the email in a sandboxed frame, which the hidden form loads with the
// text in the form, and the plain-text part under it, all filled by email-template-preview.js. Under
// it Send test email, its address filled in with the administrator's own.
func TestRender_AdminSettingsEmailTemplate_ThePreviewAndTheTestSend(t *testing.T) {
	out := serveEditor(t, &emailTemplatesAPI{email: emailTemplate()}, "fr", signedInWithSMTP()...)

	assert.Contains(t, out, `src="/static/pages/email-template-preview.js`)
	preview := regexp.MustCompile(`(?s)<section class="panel" id="emailTemplatePreviewPanel".*?</section>`).FindString(out)
	require.NotEmpty(t, preview, "the preview is drawn")
	assert.Contains(t, preview, `<h2 class="panel-title" id="previewTitle">Pré-visualização</h2>`)
	assert.Contains(t, preview, `data-preview-url="/admin/settings/email/templates/password_reset_link/fr/preview"`)
	assert.Regexp(t, `<select class="control" id="previewBrand" name="brandId"[^>]*>\s*<option value="" selected>Marca padrão \(Goiabada\)</option>\s*<option value="1">Goiabada</option>\s*<option value="4">Acme &lt;Corp&gt;</option>\s*</select>`, preview)
	assert.Contains(t, preview, `<div class="not-empty:block hidden" id="previewStatus" role="status"></div>`)
	assert.Contains(t, preview, `id="previewSubject"`)
	assert.Regexp(t, `<iframe [^>]*name="emailTemplatePreviewFrame"[^>]*sandbox=""[^>]*title="O e-mail com valores de exemplo"`, preview,
		"the frame runs no script and opens nothing")
	assert.Contains(t, preview, `id="previewText"`)

	frameForm := regexp.MustCompile(`(?s)<form id="previewFrameForm".*?</form>`).FindString(out)
	require.NotEmpty(t, frameForm, "the hidden form that loads the frame is drawn")
	assert.Contains(t, frameForm, `method="post" action="/admin/settings/email/templates/password_reset_link/fr/preview-frame" target="emailTemplatePreviewFrame" hidden`)
	for _, name := range []string{"subject", "buttonLabel", "body", "brandId"} {
		assert.Contains(t, frameForm, `<input type="hidden" name="`+name+`">`)
	}

	send := regexp.MustCompile(`(?s)<form class="panel" id="sendTestForm".*?</form>`).FindString(out)
	require.NotEmpty(t, send, "Send test email is drawn")
	assert.Contains(t, send, `action="/admin/settings/email/templates/password_reset_link/fr/send-test"`)
	assert.Regexp(t, `<input class="control" id="testAddress" type="email"[^>]*name="to" value="admin@example.com"`, send)
	assert.Regexp(t, `<button id="btnSendTest" class="button" type="submit">Enviar e-mail de teste</button>`, send)
	assert.Contains(t, send, `<div class="not-empty:block hidden" id="sendTestStatus" role="status"></div>`)
	assert.NotContains(t, send, "disabled")
}

// With SMTP off, Send test email's button is disabled, with a note pointing to the email settings.
func TestRender_AdminSettingsEmailTemplate_SMTPOffDisablesTheTestSend(t *testing.T) {
	out := serveEditor(t, &emailTemplatesAPI{email: emailTemplate()}, "fr")

	send := regexp.MustCompile(`(?s)<form class="panel" id="sendTestForm".*?</form>`).FindString(out)
	require.NotEmpty(t, send, "Send test email is drawn")
	assert.Regexp(t, `<button id="btnSendTest" class="button" type="submit" disabled aria-describedby="sendTestOff">`, send)
	assert.Contains(t, send, `id="sendTestOff"`)
	assert.Contains(t, send, "O e-mail está desligado. Ligue-o e configure o servidor SMTP para enviar um e-mail de teste:")
	assert.Contains(t, send, `<a class="text-link" href="/admin/settings/email">Configuração</a>`)
}
