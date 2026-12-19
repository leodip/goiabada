package render

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/leodip/goiabada/authserver/internal/emaildelivery"
	"github.com/leodip/goiabada/authserver/internal/emailtemplate"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
	"github.com/leodip/goiabada/authserver/web"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/personname"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sign-in page asked for in Arabic, through ui_locales or the browser, by a regional tag, by
// Chrome's Arabic lists, or listed after Persian, Emirati English or a language Goiabada does not
// ship, is drawn in Arabic, marked lang="ar" and dir="rtl", with its refusal. Japanese listed before
// Arabic reads Japanese, Moroccan French listed before it reads French, American English listed
// before it reads English, and Arabic in Latin letters reads English, each left to right (#667).
func TestArabic_SignInPageUsesQueryOrArabicHeader(t *testing.T) {
	type page struct{ html, title, button, email, password, no string }
	arabic := page{`<html lang="ar" dir="rtl"`, "تسجيل الدخول", "تسجيل الدخول", "البريد الإلكتروني", "كلمة المرور", "فشلت المصادقة."}
	japanese := page{`<html lang="ja" dir="ltr"`, "ログイン", "ログイン", "メールアドレス", "パスワード", "認証に失敗しました。"}
	french := page{`<html lang="fr" dir="ltr"`, "Connexion", "Se connecter", "Adresse e-mail", "Mot de passe", "Échec de l’authentification."}
	english := page{`<html lang="en" dir="ltr"`, "Sign in", "Sign in", "Email", "Password", "Authentication failed."}
	for _, tc := range []struct {
		target, accept string
		want           page
	}{
		{"/auth/pwd?ui_locales=ar", "en", arabic},
		{"/auth/pwd?ui_locales=ar-EG", "en", arabic},
		{"/auth/pwd", "ar-EG", arabic},
		{"/auth/pwd", "ar-SA,ar;q=0.9,en;q=0.8", arabic},
		{"/auth/pwd", "ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7", arabic},
		{"/auth/pwd", "fa,ar;q=0.9", arabic},
		{"/auth/pwd", "en-AE,ar;q=0.9", arabic},
		{"/auth/pwd", "sv-SE,ar;q=0.9", arabic},
		{"/auth/pwd", "ja,ar;q=0.9", japanese},
		{"/auth/pwd", "fr-MA,ar;q=0.9", french},
		{"/auth/pwd", "en-US,en;q=0.9,ar;q=0.8", english},
		{"/auth/pwd", "ar-Latn", english},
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
			assert.Contains(t, buf.String(), tc.want.html)
			assert.Contains(t, buf.String(), `>`+tc.want.title+`</h1>`)
			assert.Contains(t, buf.String(), `>`+tc.want.button+`</button>`)
			assert.Contains(t, buf.String(), `for="email">`+tc.want.email+`</label>`)
			assert.Contains(t, buf.String(), `for="password">`+tc.want.password+`</label>`)
			assert.Contains(t, buf.String(), tc.want.no)
		})
	}
}

// Every email, sent from its built-in definition, follows a recipient reading Arabic, in its own
// tag and in ar-EG: the subject, which begins with an Arabic letter and isolates each value it holds;
// the HTML, marked lang="ar" and dir="rtl", each of the layout's tables dir="rtl", since webmail
// clients discard <html>, and its text cell aligned right; a sentence of the body, each value set
// apart in a span of its direction; and the plain-text part, read in Arabic (#667, #936 decision 5).
func TestArabic_EveryDefinedEmailFollowsTheRecipient(t *testing.T) {
	appName := lri + "Acme Portal" + pdi
	for _, locale := range []string{"ar", "ar-EG"} {
		for _, tc := range []definedEmail{
			{emailtemplate.ActivationLink, "تفعيل حسابك", `تنتهي صلاحية الرابط خلال <span dir="rtl">5 دقائق</span>.`},
			{emailtemplate.RegistrationExistingAccount, "لديك حساب بالفعل", "لهذا العنوان حساب بالفعل، لذا لم يتم إنشاء حساب جديد."},
			{emailtemplate.Welcome, "مرحبًا بك!", "تهانينا! تم إنشاء حسابك."},
			{emailtemplate.VerificationCode, "التحقق من البريد الإلكتروني - الرمز " + lri + "482915" + pdi, `تنتهي صلاحية الرمز خلال <span dir="rtl">5 دقائق</span>.`},
			{emailtemplate.NewUserSetup, "إنشاء كلمة مرور لحسابك الجديد في " + appName, "يمكنك إنشاء كلمة المرور عبر الرابط أدناه:"},
			{emailtemplate.TestEmail, "رسالة تجريبية من " + appName, `هذه رسالة تجريبية من <span dir="ltr">Acme Portal</span>.`},
			{emailtemplate.UsernameChanged, "تغير اسم المستخدم الخاص بك", "فتواصل مع المسؤول فورا."},
			{emailtemplate.EmailAddressChanged, "تم تغيير عنوان بريدك الإلكتروني", `تم تغيير عنوان البريد الإلكتروني لحسابك في <span dir="ltr">Acme Portal</span>، لذا لن تصل إلى هذا العنوان بعد الآن رسائل بشأنه`},
			{emailtemplate.PasswordChanged, "تم تغيير كلمة المرور", `تم تغيير كلمة المرور لحسابك في <span dir="ltr">Acme Portal</span> من إعدادات حسابك.`},
			{emailtemplate.PasswordChangedByAdministrator, "قام أحد المسؤولين بتغيير كلمة المرور الخاصة بك", `قام أحد المسؤولين بتغيير كلمة المرور لحسابك في <span dir="ltr">Acme Portal</span>.`},
			{emailtemplate.PasswordReset, "تمت إعادة تعيين كلمة المرور", "عبر رابط تم إرساله إلى عنوان البريد الإلكتروني هذا."},
			{emailtemplate.OTPEnabled, "تم إعداد تطبيق مصادقة", "تم إعداد تطبيق مصادقة لحسابك في"},
			{emailtemplate.OTPDisabled, "تمت إزالة تطبيق المصادقة الخاص بك", "تمت إزالة تطبيق المصادقة من حسابك في"},
			{emailtemplate.OTPDisabledByAdministrator, "أزال أحد المسؤولين تطبيق المصادقة الخاص بك", "أزال أحد المسؤولين تطبيق المصادقة من حسابك في"},
			{emailtemplate.RecoveryCodeUsed, "تم استخدام رمز استرداد لتسجيل الدخول", "رموز الاسترداد غير المستخدمة المتبقية: 3."},
			{emailtemplate.RecoveryCodesCreated, "تم إنشاء رموز الاسترداد الخاصة بك", "تم إنشاء مجموعة من رموز الاسترداد لحسابك في"},
			{emailtemplate.RecoveryCodesRemoved, "تمت إزالة رموز الاسترداد الخاصة بك", ". لم يعد بإمكانك استخدامها لتسجيل الدخول."},
			{emailtemplate.RecoveryCodesRemovedByAdministrator, "أزال أحد المسؤولين رموز الاسترداد الخاصة بك", "أزال أحد المسؤولين رموز الاسترداد من حسابك في"},
			{emailtemplate.RecoveryCodesLockout, "تم تعطيل رموز الاسترداد الخاصة بك", "بعد 100 محاولة فاشلة متتالية. لم تعد رموز الاسترداد مقبولة حتى لو كانت صحيحة."},
			{emailtemplate.RecoveryCodesReplaced, "تم استبدال رموز الاسترداد", "لم يعد بالإمكان استخدام رموز الاسترداد السابقة، سواء تم استخدامها أم لا."},
			{emailtemplate.OTPLockout, "تم تعطيل تطبيق المصادقة بعد إدخال رموز خاطئة كثيرة", "يرجى تسجيل الدخول بطريقة أخرى من طرق تسجيل الدخول لديك، إن وجدت، أو باستخدام رمز استرداد."},
			{emailtemplate.AccountDeleted, "تم حذف حسابك", "فقد كان شخص آخر يعرف كلمة المرور الخاصة بك."},
			{emailtemplate.AccountDeletedByAdministrator, "قام أحد المسؤولين بحذف حسابك", `قام أحد المسؤولين بحذف حسابك في <span dir="ltr">Acme Portal</span>.`},
			{emailtemplate.PasswordResetLink, "إعادة تعيين كلمة المرور", "يمكنك إعادة تعيين كلمة المرور عبر الرابط أدناه:"},
		} {
			t.Run(locale+"/"+tc.email.ID, func(t *testing.T) {
				message := renderDefinition(t, tc.email, locale, emailDirectionBrand())
				assert.Equal(t, tc.subject, message.Subject)
				assert.Contains(t, message.HTML, `<html lang="ar" dir="rtl">`)
				tables := layoutTables(t, message.HTML)
				assert.Equal(t, 3, tables.Length(), "the area behind the card, the card and the footer")
				tables.Each(func(_ int, table *goquery.Selection) {
					dir, _ := table.Attr("dir")
					assert.Equal(t, "rtl", dir)
				})
				assert.Equal(t, "right", styleOf(cardCell(t, message.HTML))["text-align"])
				assert.Contains(t, message.HTML, tc.sentence)
				if tc.email == emailtemplate.VerificationCode {
					assert.Contains(t, message.HTML, `<p dir="ltr" style=`, "the boxed code reads left to right")
					assert.Contains(t, message.HTML, `">482915</p>`, "the code is drawn")
				}
				text, err := emaildelivery.PlainText(message.HTML)
				require.NoError(t, err)
				if tc.email == emailtemplate.TestEmail { // which, as in English, does not close
					assert.Contains(t, text, "هذه رسالة تجريبية من "+appName+".", "the plain-text part isolates the app name")
				} else {
					assert.Contains(t, text, "مع أطيب التحيات،\n"+appName, "the plain-text part closes in Arabic, the app name isolated")
				}
				assert.NotContains(t, message.HTML, "{{")
			})
		}
	}
}

// A recipient whose page language is Automatic and whose Language and region is ar or ar-EG gets the
// Arabic email, whatever the sender's request read. A recipient named ليلى and حداد is greeted
// "مرحبًا ليلى حداد،", given name first, the Arabic comma after the name, alone in the first
// paragraph; one with no name is greeted by the address the email is sent to after مرحبًا.
// {{expiry}} follows خلال, a lifetime of one or two units said in words in the form that follows a
// preposition ("خلال ساعتين") and every other with its digit, and "مع أطيب التحيات،" closes the
// email on its own line above the app name, in one paragraph (#667 decisions 4 and 8). The
// activation link, which offers no name, opens "مرحبًا،".
func TestArabic_ARecipientIsGreetedByNameWithTheExpiryAfterKhilal(t *testing.T) {
	recipients := []struct{ name, greeting string }{
		{personname.FullName("ليلى", "", "حداد"), "مرحبًا ليلى حداد،"},
		{emailtemplate.RecipientName("", "layla@example.com"), "مرحبًا layla@example.com،"},
	}
	for _, locale := range []string{"ar", "ar-EG"} {
		for _, recipient := range recipients {
			for _, tc := range []struct {
				expiry time.Duration
				unit   string
			}{
				{time.Minute, "دقيقة واحدة"},
				{2 * time.Minute, "دقيقتين"},
				{5 * time.Minute, "5 دقائق"},
				{30 * time.Minute, "30 دقيقة"},
				{time.Hour, "ساعة واحدة"},
				{2 * time.Hour, "ساعتين"},
				{3 * time.Hour, "3 ساعات"},
				{24 * time.Hour, "24 ساعة"},
			} {
				for _, email := range []struct {
					email             *emailtemplate.Email
					subject, greeting string
					sentence          string
				}{
					{emailtemplate.ActivationLink, "تفعيل حسابك", "مرحبًا،", "تنتهي صلاحية الرابط خلال " + tc.unit + "."},
					{emailtemplate.PasswordResetLink, "إعادة تعيين كلمة المرور", recipient.greeting, "تنتهي صلاحية الرابط خلال " + tc.unit + "."},
					{emailtemplate.VerificationCode, "التحقق من البريد الإلكتروني - الرمز " + lri + "482915" + pdi, recipient.greeting, "تنتهي صلاحية الرمز خلال " + tc.unit + "."},
					{emailtemplate.NewUserSetup, "إنشاء كلمة مرور لحسابك الجديد في " + lri + "Acme Portal" + pdi, recipient.greeting, "تنتهي صلاحية الرابط خلال " + tc.unit + "."},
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
						assert.Equal(t, "ar", lang)
						dir, _ := doc.Find("html").Attr("dir")
						assert.Equal(t, "rtl", dir)
						paragraphs := doc.Find("main p")
						require.Positive(t, paragraphs.Length())
						assert.Equal(t, email.greeting, strings.TrimSpace(paragraphs.First().Text()), "the greeting is the first paragraph, alone")
						closing := paragraphs.Last()
						assert.Equal(t, "مع أطيب التحيات،\nAcme Portal", strings.TrimSpace(closing.Text()), "مع أطيب التحيات، closes the email above the app name")
						assert.Equal(t, 1, closing.Find("br").Length(), "the app name is on its own line")
						body := doc.Find("main").Text()
						assert.Contains(t, body, email.sentence)
						assert.NotContains(t, body, "حداد ليلى")
						assert.NotContains(t, message.HTML, "{{")
					})
				}
			}
		}
	}
}

// The link's lifetime of a day reads "تنتهي صلاحية الرابط خلال 24 ساعة." in the password reset link,
// the lifetime set apart right to left, since it is written in Arabic.
func TestArabic_ALinkOfADayExpiresIn24Hours(t *testing.T) {
	ctx := i18n.WithLocale(reqctx.WithSettings(context.Background(), &record.Settings{AppName: "Acme Portal"}), true, "ar-EG", "en")
	values := definitionValues
	values.Expiry = 24 * time.Hour
	message, err := New(web.TemplateFS(), web.StaticFS(), nil).WithBaseURL(emailBaseURL).
		RenderEmail(httptest.NewRequest(http.MethodPost, "/", nil).WithContext(ctx), emailtemplate.PasswordResetLink, values)
	require.NoError(t, err)
	assert.Contains(t, message.HTML, `<p>تنتهي صلاحية الرابط خلال <span dir="rtl">24 ساعة</span>.</p>`)
	text, err := emaildelivery.PlainText(message.HTML)
	require.NoError(t, err)
	assert.Contains(t, text, "تنتهي صلاحية الرابط خلال "+fsi+"24 ساعة"+pdi+".")
}

// Each bold sentence of an Arabic email is drawn bold, with no asterisk left in the email (#667).
func TestArabic_BoldSentencesAreDrawnBold(t *testing.T) {
	for _, tc := range []struct {
		email *emailtemplate.Email
		bold  string
	}{
		{emailtemplate.NewUserSetup, "تنتهي صلاحية الرابط خلال 5 دقائق. إذا انتهت صلاحيته، يرجى التواصل مع المسؤول، الذي يمكنه تعيين كلمة المرور الخاصة بك أو إتاحة طلب رابط جديد لك من صفحة تسجيل الدخول."},
		{emailtemplate.PasswordResetLink, "إذا لم يتم طلب إعادة تعيين كلمة المرور، يرجى تجاهل هذه الرسالة."},
		{emailtemplate.EmailAddressChanged, "إذا لم يكن منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		{emailtemplate.PasswordChanged, "إذا لم يكن منك، فقد يكون شخص آخر يستخدم حسابك."},
		{emailtemplate.PasswordChangedByAdministrator, "إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول."},
		{emailtemplate.PasswordReset, "إذا لم يكن ذلك منك، فقد يتمكن شخص آخر من قراءة بريدك الإلكتروني واستخدام حسابك."},
		{emailtemplate.OTPEnabled, "إذا لم يكن منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		{emailtemplate.OTPDisabled, "إذا لم يكن منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		{emailtemplate.OTPDisabledByAdministrator, "إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول."},
		{emailtemplate.RecoveryCodeUsed, "إذا لم يكن ذلك منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك ولديه رموز الاسترداد الخاصة بك."},
		{emailtemplate.RecoveryCodesCreated, "إذا لم يكن ذلك متوقعًا، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		{emailtemplate.RecoveryCodesRemoved, "إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول."},
		{emailtemplate.RecoveryCodesRemovedByAdministrator, "إذا لم يكن ذلك متوقعًا، يرجى التواصل مع المسؤول."},
		{emailtemplate.RecoveryCodesLockout, "إذا لم يكن ذلك متوقعًا، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		{emailtemplate.RecoveryCodesReplaced, "إذا لم يكن ذلك منك، فقد يكون شخص آخر يعرف كلمة المرور الخاصة بك."},
		{emailtemplate.OTPLockout, "لم يكن من الممكن إدخال هذه الرموز إلا بعد كلمة المرور الخاصة بك، لذا قد يكون شخص آخر يعرفها."},
		{emailtemplate.AccountDeleted, "إذا لم يكن منك، فقد كان شخص آخر يعرف كلمة المرور الخاصة بك."},
	} {
		t.Run(tc.email.ID, func(t *testing.T) {
			message := renderDefinition(t, tc.email, "ar-EG", nil)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
			require.NoError(t, err)
			var drawn []string
			doc.Find("main strong").Each(func(_ int, s *goquery.Selection) { drawn = append(drawn, s.Text()) })
			assert.Equal(t, []string{tc.bold}, drawn)
			assert.NotContains(t, doc.Find("main").Text(), "*")
		})
	}
}

// Every built-in email but the test email closes "مع أطيب التحيات،" on its own line with the app
// name on the next, in one paragraph, as English closes "Best regards," above it; the test email
// does not close (#667 decision 4).
func TestArabic_EveryEmailButTheTestEmailClosesWithBestRegards(t *testing.T) {
	for _, email := range emailtemplate.BuiltIns() {
		t.Run(email.ID, func(t *testing.T) {
			message := renderDefinition(t, email, "ar-EG", nil)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(message.HTML))
			require.NoError(t, err)
			last := doc.Find("main p").Last()
			if email == emailtemplate.TestEmail {
				assert.NotContains(t, doc.Find("main").Text(), "مع أطيب التحيات")
				return
			}
			assert.Equal(t, "مع أطيب التحيات،\nAcme Portal", strings.TrimSpace(last.Text()))
			assert.Equal(t, 1, last.Find("br").Length(), "the app name is on its own line")
		})
	}
}
