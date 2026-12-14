package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
)

// An email sent from its built-in definition (#818) is drawn in the email layout, in the brand of
// the page it was sent from, in the built-in language that matches the recipient's, with its
// subject as its title.

// definitionValues are the values the tests send an email with.
var definitionValues = emailtemplate.Values{
	Name: "Ana", Link: buttonLink, Code: "482915", Expiry: 5 * time.Minute, CodesLeft: 3,
}

// renderDefinition renders email for a recipient reading locale, in brand, through a renderer whose
// base URL is emailBaseURL.
func renderDefinition(t *testing.T, email *emailtemplate.Email, locale string, brand *record.Brand) emailtemplate.Message {
	t.Helper()
	var brands PageBrandReader
	if brand != nil {
		brands = &defaultBrandStub{brand: brand, assets: kitAssets}
	}
	return renderDefinitionWith(t, New(web.TemplateFS(), web.StaticFS(), brands).WithBaseURL(emailBaseURL), email, locale)
}

func renderDefinitionWith(t *testing.T, renderer *Renderer, email *emailtemplate.Email, locale string) emailtemplate.Message {
	t.Helper()
	ctx := reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"})
	ctx = i18n.WithLocale(ctx, true, locale, "en")
	req := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx)
	message, err := renderer.RenderEmail(req, email, definitionValues)
	require.NoError(t, err)
	return message
}

// The password reset link for a recipient reading each language, a regional variant reading its
// language's text and a language with none reading English: the subject, the title, which is the
// subject, the language the email is marked with, and its first sentence.
func TestRenderEmail_ThePasswordResetLinkFollowsTheRecipient(t *testing.T) {
	for _, tc := range []struct {
		locale, lang, subject, sentence string
	}{
		{"en", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"en-GB", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"de-AT", "de", "Passwort zurücksetzen", "öffnen Sie diesen Link, um Ihr Passwort zurückzusetzen:"},
		{"es-MX", "es", "Restablecimiento de contraseña", "Para restablecer tu contraseña, abre este enlace:"},
		{"fr-CA", "fr", "Réinitialisation du mot de passe", "Pour réinitialiser votre mot de passe"},
		{"id-ID", "id", "Atur ulang kata sandi", "Anda dapat mengatur ulang kata sandi Anda melalui tautan di bawah ini:"},
		{"in", "id", "Atur ulang kata sandi", "Anda dapat mengatur ulang kata sandi Anda melalui tautan di bawah ini:"},
		{"it-CH", "it", "Reimpostazione della password", "Per reimpostare la password, apri questo link:"},
		{"pl-PL", "pl", "Resetowanie hasła", "Aby zresetować hasło, kliknij poniższy link:"},
		{"ru-RU", "ru", "Сброс пароля", "Чтобы сбросить пароль, перейдите по ссылке ниже:"},
		{"ru-UA", "ru", "Сброс пароля", "Чтобы сбросить пароль, перейдите по ссылке ниже:"},
		{"sw", "sw", "Weka upya nenosiri", "Unaweza kuweka upya nenosiri lako kwa kubofya kiungo kilicho hapa chini:"},
		{"sw-KE", "sw", "Weka upya nenosiri", "Unaweza kuweka upya nenosiri lako kwa kubofya kiungo kilicho hapa chini:"},
		{"sw-TZ", "sw", "Weka upya nenosiri", "Unaweza kuweka upya nenosiri lako kwa kubofya kiungo kilicho hapa chini:"},
		{"sw-UG", "sw", "Weka upya nenosiri", "Unaweza kuweka upya nenosiri lako kwa kubofya kiungo kilicho hapa chini:"},
		{"sw-CD", "sw", "Weka upya nenosiri", "Unaweza kuweka upya nenosiri lako kwa kubofya kiungo kilicho hapa chini:"},
		{"uk", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"ja", "ja", "パスワードのリセット", "以下のリンクから、パスワードをリセットできます。"},
		{"ja-JP", "ja", "パスワードのリセット", "以下のリンクから、パスワードをリセットできます。"},
		{"ko", "ko", "비밀번호 재설정", "아래 링크를 클릭하여 비밀번호를 재설정할 수 있습니다."},
		{"ko-KR", "ko", "비밀번호 재설정", "아래 링크를 클릭하여 비밀번호를 재설정할 수 있습니다."},
		{"ko-KP", "ko", "비밀번호 재설정", "아래 링크를 클릭하여 비밀번호를 재설정할 수 있습니다."},
		{"hi", "hi", "पासवर्ड रीसेट", "अपना पासवर्ड रीसेट करने के लिए नीचे दिए गए लिंक पर क्लिक करें:"},
		{"hi-IN", "hi", "पासवर्ड रीसेट", "अपना पासवर्ड रीसेट करने के लिए नीचे दिए गए लिंक पर क्लिक करें:"},
		{"ar", "ar", "إعادة تعيين كلمة المرور", "يمكنك إعادة تعيين كلمة المرور عبر الرابط أدناه:"},
		{"ar-EG", "ar", "إعادة تعيين كلمة المرور", "يمكنك إعادة تعيين كلمة المرور عبر الرابط أدناه:"},
		{"ar-SA", "ar", "إعادة تعيين كلمة المرور", "يمكنك إعادة تعيين كلمة المرور عبر الرابط أدناه:"},
		{"ar-Latn", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"fa", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"mr", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"zh-Hans", "zh-Hans", "重置密码", "您可以点击下面的链接重置密码："},
		{"zh-CN", "zh-Hans", "重置密码", "您可以点击下面的链接重置密码："},
		{"zh-SG", "zh-Hans", "重置密码", "您可以点击下面的链接重置密码："},
		{"zh-TW", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"zh-HK", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"sv", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"pt", "pt-BR", "Redefinição de senha", "Você pode redefinir sua senha clicando no link abaixo:"},
		{"nl", "en", "Password reset", "You can reset your password by clicking the link below:"},
		{"sv-SE", "en", "Password reset", "You can reset your password by clicking the link below:"},
	} {
		t.Run(tc.locale, func(t *testing.T) {
			message := renderDefinition(t, emailtemplate.PasswordResetLink, tc.locale, nil)

			assert.Equal(t, tc.subject, message.Subject)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
			require.NoError(t, err)
			assert.Equal(t, tc.subject, doc.Find("title").Text(), "the title is the subject")
			lang, _ := doc.Find("html").Attr("lang")
			assert.Equal(t, tc.lang, lang)
			assert.Contains(t, doc.Find("main").Text(), tc.sentence)
			// Arabic, read right to left, sets the app name apart in a span of its direction.
			assert.Regexp(t, `(<br>\n|<p>)(<span dir="ltr">)?Acme Portal(</span>)?</p>`, message.HTML, "signed with the app name")
			assert.NotContains(t, message.HTML, "{{")
		})
	}
}

// The values reach the body as the recipient reads them: the name, the link drawn as a link to
// itself in the brand's color, and the expiry in the email's language.
func TestRenderEmail_DrawsItsValuesInTheBrand(t *testing.T) {
	message := renderDefinition(t, emailtemplate.PasswordResetLink, "de", themedBrand(record.BrandAppearanceLight, "plum"))

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
	require.NoError(t, err)
	main := doc.Find("main")
	assert.Contains(t, main.Text(), "Guten Tag Ana,")
	assert.Contains(t, main.Text(), "Der Link läuft nach 5 Minuten ab.")
	drawn := readEmailAction(t, message.HTML)
	require.Len(t, drawn.buttons, 1)
	assert.Equal(t, "Passwort zurücksetzen", drawn.buttons[0].label)
	assert.Equal(t, []string{buttonLink}, drawn.links)
	assert.Equal(t, []string{"#7a3aa8"}, drawn.linkColors)
}

// A render without the settings is refused, as a page's is.
func TestRenderEmail_RefusesARequestWithoutSettings(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	_, err := New(web.TemplateFS(), web.StaticFS(), nil).RenderEmail(req, emailtemplate.PasswordResetLink, definitionValues)
	require.ErrorIs(t, err, reqctx.ErrNoSettings)
}

// definedEmail is an email sent from its built-in definition as a recipient reading one language
// gets it: its subject and a sentence of its body.
type definedEmail struct {
	email             *emailtemplate.Email
	subject, sentence string
}

// assertDefinedEmailsFollowTheRecipient renders each email for a recipient reading each of locales,
// and holds it to its subject, to being marked with lang, and to its sentence; the verification code
// holds its code.
func assertDefinedEmailsFollowTheRecipient(t *testing.T, locales []string, lang string, emails []definedEmail) {
	t.Helper()
	for _, locale := range locales {
		for _, tc := range emails {
			t.Run(locale+"/"+tc.email.ID, func(t *testing.T) {
				message := renderDefinition(t, tc.email, locale, nil)
				assert.Equal(t, tc.subject, message.Subject)
				assert.Contains(t, message.HTML, `<html lang="`+lang+`" dir="ltr">`)
				assert.Contains(t, message.HTML, tc.sentence)
				if tc.email == emailtemplate.VerificationCode {
					assert.Contains(t, message.HTML, `">482915</p>`, "the code is drawn")
				}
			})
		}
	}
}
