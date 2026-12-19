package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/personname"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sign-in page asked for in Hindi, through ui_locales or the browser, by Chrome's Hindi list, or
// listed after Marathi, Indian English or a language Goiabada does not ship, is drawn in Hindi with
// its refusal, which ends in the danda. Japanese listed before Hindi reads Japanese, Indian English
// listed before it reads English, and Hindi in Latin script reads English (#670 decision 3).
func TestHindi_SignInPageUsesQueryOrHindiHeader(t *testing.T) {
	type page struct{ lang, title, button, email, password, no string }
	hindi := page{"hi", "लॉग इन", "लॉग इन करें", "ईमेल पता", "पासवर्ड", "ऑथेंटिकेशन विफल रहा।"}
	japanese := page{"ja", "ログイン", "ログイン", "メールアドレス", "パスワード", "認証に失敗しました。"}
	english := page{"en", "Sign in", "Sign in", "Email", "Password", "Authentication failed."}
	for _, tc := range []struct {
		target, accept string
		want           page
	}{
		{"/auth/pwd?ui_locales=hi", "en", hindi},
		{"/auth/pwd?ui_locales=hi-IN", "en", hindi},
		{"/auth/pwd", "hi-IN", hindi},
		{"/auth/pwd", "hi-IN,hi;q=0.9,en-US;q=0.8,en;q=0.7", hindi},
		{"/auth/pwd", "mr,hi;q=0.9", hindi},
		{"/auth/pwd", "en-IN,hi;q=0.9", hindi},
		{"/auth/pwd", "sv-SE,hi;q=0.9", hindi},
		{"/auth/pwd", "ja,hi;q=0.9", japanese},
		{"/auth/pwd", "en-IN,en;q=0.9,hi;q=0.8", english},
		{"/auth/pwd", "hi-Latn", english},
	} {
		t.Run(tc.target+tc.accept, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Header.Set("Accept-Language", tc.accept)
			req = req.WithContext(reqctx.WithSettings(req.Context(), &record.Settings{AppName: "Test"}))
			req = req.WithContext(i18n.ResolveRequestLocale(req.Context(), req))
			buf, err := New(web.TemplateFS(), web.StaticFS(), nil).RenderTemplateToBuffer(req,
				"layouts/auth_layout.html", "auth_pwd.html", map[string]interface{}{
					"error": i18n.NewLocalizedError(i18n.ErrCodeLoginAuthFailed, nil).Localize(req.Context()),
				})
			require.NoError(t, err)
			assert.Contains(t, buf.String(), `<html lang="`+tc.want.lang+`"`)
			assert.Contains(t, buf.String(), `>`+tc.want.title+`</h1>`)
			assert.Contains(t, buf.String(), `>`+tc.want.button+`</button>`)
			assert.Contains(t, buf.String(), `for="email">`+tc.want.email+`</label>`)
			assert.Contains(t, buf.String(), `for="password">`+tc.want.password+`</label>`)
			assert.Contains(t, buf.String(), tc.want.no)
		})
	}
}

// Every email, sent from its built-in definition (#818), follows a recipient reading Hindi, in its
// own tag and in hi-IN: the subject, the language the email is marked with, and a sentence of the
// body, the activation link's and the verification code's saying how long they last with a
// postposition after the lifetime, and the recovery code notice's giving the codes left.
func TestHindi_EveryDefinedEmailFollowsTheRecipient(t *testing.T) {
	assertDefinedEmailsFollowTheRecipient(t, []string{"hi", "hi-IN"}, "hi", []definedEmail{
		{emailtemplate.ActivationLink, "अपना खाता सक्रिय करें", "यह लिंक 5 मिनट में समाप्त हो जाएगा।"},
		{emailtemplate.RegistrationExistingAccount, "आपका खाता पहले से मौजूद है", "इस पते का खाता पहले से मौजूद है, इसलिए कोई नया खाता नहीं बनाया गया।"},
		{emailtemplate.Welcome, "स्वागत है!", "बधाई हो! आपका खाता बना दिया गया है।"},
		{emailtemplate.VerificationCode, "ईमेल पते की पुष्टि - कोड 482915", "यह कोड 5 मिनट में समाप्त हो जाएगा।"},
		{emailtemplate.NewUserSetup, "Acme Portal - अपने नए खाते के लिए पासवर्ड बनाएं", "अपना पासवर्ड बनाने के लिए नीचे दिए गए लिंक पर क्लिक करें:"},
		{emailtemplate.TestEmail, "Acme Portal - टेस्ट ईमेल", "यह Acme Portal से भेजा गया एक टेस्ट ईमेल है।"},
		{emailtemplate.UsernameChanged, "आपका उपयोगकर्ता नाम बदल गया है", "तुरंत अपने एडमिन से संपर्क करें।"},
		{emailtemplate.EmailAddressChanged, "आपका ईमेल पता बदल दिया गया है", "आपके Acme Portal खाते का ईमेल पता बदल दिया गया है"},
		{emailtemplate.PasswordChanged, "आपका पासवर्ड बदल दिया गया है", "खाता सेटिंग से आपके Acme Portal खाते का पासवर्ड बदल दिया गया है।"},
		{emailtemplate.PasswordChangedByAdministrator, "एक एडमिन ने आपका पासवर्ड बदल दिया है", "एक एडमिन ने आपके Acme Portal खाते का पासवर्ड बदल दिया है।"},
		{emailtemplate.PasswordReset, "आपका पासवर्ड रीसेट कर दिया गया है", "इस ईमेल पते पर भेजे गए लिंक से आपके Acme Portal खाते का पासवर्ड रीसेट कर दिया गया है।"},
		{emailtemplate.OTPEnabled, "ऑथेंटिकेटर ऐप सेट अप किया गया", "खाते के लिए एक ऑथेंटिकेटर ऐप सेट अप किया गया है।"},
		{emailtemplate.OTPDisabled, "आपका ऑथेंटिकेटर ऐप हटा दिया गया", "खाते से ऑथेंटिकेटर ऐप हटा दिया गया है।"},
		{emailtemplate.OTPDisabledByAdministrator, "एडमिन ने आपका ऑथेंटिकेटर ऐप हटा दिया", "खाते से ऑथेंटिकेटर ऐप हटा दिया है।"},
		{emailtemplate.RecoveryCodeUsed, "लॉग इन के लिए एक रिकवरी कोड का उपयोग किया गया", "अभी तक उपयोग न किए गए रिकवरी कोड: 3।"},
		{emailtemplate.RecoveryCodesCreated, "आपके रिकवरी कोड बनाए गए", "खाते के लिए रिकवरी कोड का एक सेट बनाया गया है।"},
		{emailtemplate.RecoveryCodesRemoved, "आपके रिकवरी कोड हटा दिए गए", "खाते से रिकवरी कोड हटा दिए गए हैं। अब इनसे लॉग इन नहीं किया जा सकता।"},
		{emailtemplate.RecoveryCodesRemovedByAdministrator, "एडमिन ने आपके रिकवरी कोड हटा दिए", "खाते से रिकवरी कोड हटा दिए हैं। अब इनसे लॉग इन नहीं किया जा सकता।"},
		{emailtemplate.RecoveryCodesLockout, "आपके रिकवरी कोड बंद कर दिए गए", "खाते के रिकवरी कोड बंद कर दिए गए हैं। अब सही रिकवरी कोड भी स्वीकार नहीं किए जाते।"},
		{emailtemplate.RecoveryCodesReplaced, "आपके रिकवरी कोड बदल दिए गए हैं", "आपके पिछले रिकवरी कोड अब काम नहीं करते, चाहे उनका उपयोग हुआ हो या नहीं।"},
		{emailtemplate.OTPLockout, "बहुत ज़्यादा गलत कोड के बाद आपका ऑथेंटिकेटर बंद कर दिया गया है", "अगर आपके पास लॉग इन करने का कोई दूसरा तरीका है, तो उससे लॉग इन करें या किसी रिकवरी कोड का इस्तेमाल करें।"},
		{emailtemplate.AccountDeleted, "आपका खाता मिटा दिया गया है", "किसी और को आपका पासवर्ड पता था।"},
		{emailtemplate.AccountDeletedByAdministrator, "एक एडमिन ने आपका खाता मिटा दिया है", "एक एडमिन ने आपका Acme Portal खाता मिटा दिया है।"},
		{emailtemplate.PasswordResetLink, "पासवर्ड रीसेट", "अपना पासवर्ड रीसेट करने के लिए नीचे दिए गए लिंक पर क्लिक करें:"},
	})
}

// A recipient whose page language is Automatic and whose Language and region is hi or hi-IN gets the
// Hindi email, whatever the sender's request read. A recipient named प्रिया and शर्मा is greeted
// "नमस्ते प्रिया शर्मा,", given name first, alone in the first paragraph; one with no name is
// greeted by the address the email is sent to after नमस्ते. {{expiry}} writes its unit in the form
// that stands before a postposition ("1 घंटे में"), and "धन्यवाद," closes the email on its own line
// above the app name, in one paragraph (#670 decisions 6 and 7). The activation link, which offers
// no name, opens "नमस्ते,".
func TestHindi_ARecipientIsGreetedByNameWithTheExpiryBeforeItsPostposition(t *testing.T) {
	recipients := []struct{ name, greeting string }{
		{personname.FullName("प्रिया", "", "शर्मा"), "नमस्ते प्रिया शर्मा,"},
		{emailtemplate.RecipientName("", "priya@example.com"), "नमस्ते priya@example.com,"},
	}
	for _, locale := range []string{"hi", "hi-IN"} {
		for _, recipient := range recipients {
			for _, tc := range []struct {
				expiry time.Duration
				unit   string
			}{
				{5 * time.Minute, "5 मिनट"},
				{30 * time.Minute, "30 मिनट"},
				{time.Hour, "1 घंटे"},
				{24 * time.Hour, "24 घंटे"},
			} {
				for _, email := range []struct {
					email             *emailtemplate.Email
					subject, greeting string
					sentence          string
				}{
					{emailtemplate.ActivationLink, "अपना खाता सक्रिय करें", "नमस्ते,", "यह लिंक " + tc.unit + " में समाप्त हो जाएगा।"},
					{emailtemplate.PasswordResetLink, "पासवर्ड रीसेट", recipient.greeting, "यह लिंक " + tc.unit + " में समाप्त हो जाएगा।"},
					{emailtemplate.VerificationCode, "ईमेल पते की पुष्टि - कोड 482915", recipient.greeting, "यह कोड " + tc.unit + " में समाप्त हो जाएगा।"},
					{emailtemplate.NewUserSetup, "Acme Portal - अपने नए खाते के लिए पासवर्ड बनाएं", recipient.greeting, "यह लिंक " + tc.unit + " तक काम करेगा।"},
				} {
					t.Run(locale+"/"+recipient.greeting+"/"+email.email.ID+"/"+tc.expiry.String(), func(t *testing.T) {
						ctx := reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"})
						sender := httptest.NewRequest(http.MethodPost, "/forgot-password?ui_locales=de", nil).WithContext(ctx)
						sender.Header.Set("Accept-Language", "it")
						ctx = i18n.WithRecipientLanguage(i18n.ResolveRequestLocale(ctx, sender), "", locale)
						values := definitionValues
						values.Name = recipient.name
						values.Expiry = tc.expiry

						message, err := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL).
							RenderEmail(sender.WithContext(ctx), email.email, values)
						require.NoError(t, err)

						assert.Equal(t, email.subject, message.Subject)
						doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
						require.NoError(t, err)
						lang, _ := doc.Find("html").Attr("lang")
						assert.Equal(t, "hi", lang)
						paragraphs := doc.Find("main p")
						require.Positive(t, paragraphs.Length())
						assert.Equal(t, email.greeting, strings.TrimSpace(paragraphs.First().Text()), "the greeting is the first paragraph, alone")
						closing := paragraphs.Last()
						assert.Equal(t, "धन्यवाद,\nAcme Portal", strings.TrimSpace(closing.Text()), "धन्यवाद, closes the email above the app name")
						assert.Equal(t, 1, closing.Find("br").Length(), "the app name is on its own line")
						body := doc.Find("main").Text()
						assert.Contains(t, body, email.sentence)
						assert.NotContains(t, body, "शर्मा प्रिया")
						assert.NotContains(t, message.HTML, "{{")
					})
				}
			}
		}
	}
}

// Each bold sentence of a Hindi email is drawn bold, with no asterisk left in the email (#670).
func TestHindi_BoldSentencesAreDrawnBold(t *testing.T) {
	for _, tc := range []struct {
		email *emailtemplate.Email
		bold  string
	}{
		{emailtemplate.NewUserSetup, "यह लिंक 5 मिनट तक काम करेगा। अगर यह समाप्त हो गया है, तो अपने एडमिन से संपर्क करें, जो आपका पासवर्ड सेट कर सकते हैं या लॉग इन पेज से नया लिंक मांगने की सुविधा दे सकते हैं।"},
		{emailtemplate.PasswordResetLink, "अगर आपने पासवर्ड रीसेट का अनुरोध नहीं किया है, तो कृपया इस ईमेल को अनदेखा करें।"},
		{emailtemplate.EmailAddressChanged, "अगर यह बदलाव आपने नहीं किया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		{emailtemplate.PasswordChanged, "अगर यह बदलाव आपने नहीं किया है, तो हो सकता है कि कोई और आपके खाते का उपयोग कर रहा हो।"},
		{emailtemplate.PasswordChangedByAdministrator, "अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।"},
		{emailtemplate.PasswordReset, "अगर इसे आपने रीसेट नहीं किया है, तो हो सकता है कि कोई और आपके ईमेल पढ़ सकता हो और आपके खाते का उपयोग कर सकता हो।"},
		{emailtemplate.OTPEnabled, "अगर इसे आपने सेट अप नहीं किया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		{emailtemplate.OTPDisabled, "अगर यह बदलाव आपने नहीं किया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		{emailtemplate.OTPDisabledByAdministrator, "अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।"},
		{emailtemplate.RecoveryCodeUsed, "अगर यह लॉग इन आपने नहीं किया था, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो और उसके पास आपके रिकवरी कोड भी हों।"},
		{emailtemplate.RecoveryCodesCreated, "अगर आपको इसकी उम्मीद नहीं थी, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		{emailtemplate.RecoveryCodesRemoved, "अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।"},
		{emailtemplate.RecoveryCodesRemovedByAdministrator, "अगर आपको इसकी उम्मीद नहीं थी, तो अपने एडमिन से संपर्क करें।"},
		{emailtemplate.RecoveryCodesLockout, "अगर आपको इसकी उम्मीद नहीं थी, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		{emailtemplate.RecoveryCodesReplaced, "अगर इसे आपने नहीं बनाया है, तो हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		{emailtemplate.OTPLockout, "ये कोड आपका पासवर्ड दर्ज होने के बाद ही दर्ज किए जा सकते थे, इसलिए हो सकता है कि किसी और को आपका पासवर्ड पता हो।"},
		{emailtemplate.AccountDeleted, "अगर यह बदलाव आपने नहीं किया है, तो किसी और को आपका पासवर्ड पता था।"},
	} {
		t.Run(tc.email.ID, func(t *testing.T) {
			message := renderDefinition(t, tc.email, "hi-IN", nil)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
			require.NoError(t, err)
			var drawn []string
			doc.Find("main strong").Each(func(_ int, s *goquery.Selection) { drawn = append(drawn, s.Text()) })
			assert.Equal(t, []string{tc.bold}, drawn)
			assert.NotContains(t, doc.Find("main").Text(), "*")
		})
	}
}

// Every built-in email but the test email closes "धन्यवाद," on its own line with the app name on the
// next, in one paragraph, as English closes "Best regards," above it; the test email does not close
// (#670 decision 6).
func TestHindi_EveryEmailButTheTestEmailClosesWithThanks(t *testing.T) {
	for _, email := range emailtemplate.BuiltIns() {
		t.Run(email.ID, func(t *testing.T) {
			message := renderDefinition(t, email, "hi-IN", nil)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
			require.NoError(t, err)
			last := strings.TrimSpace(doc.Find("main p").Last().Text())
			if email == emailtemplate.TestEmail {
				assert.NotContains(t, doc.Find("main").Text(), "धन्यवाद")
				return
			}
			assert.Equal(t, "धन्यवाद,\nAcme Portal", last)
		})
	}
}
