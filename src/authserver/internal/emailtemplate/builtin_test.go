package emailtemplate

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/unicode/norm"
)

// The built-in languages, as the catalogs built into Goiabada are tagged.
var builtInLanguages = []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"}

func TestLanguages_AreTheBuiltInOnes(t *testing.T) {
	assert.Equal(t, builtInLanguages, Languages)
	// A catalog built in without email text would leave its readers on English emails.
	assert.Equal(t, i18n.CatalogTags(), Languages, "the email languages are the built-in catalogs")
}

// Every built-in email holds its text in each built-in language, passes its own rules in each (#818
// decision 8), and has a button label exactly when it offers the button (decision 5).
func TestBuiltIns_EveryTextPassesItsOwnRules(t *testing.T) {
	require.NotEmpty(t, BuiltIns())
	seen := map[string]bool{}
	for _, email := range BuiltIns() {
		assert.False(t, seen[email.ID], "%s is defined once", email.ID)
		seen[email.ID] = true
		require.Len(t, email.BuiltIn, len(builtInLanguages), "%s is written in each built-in language", email.ID)
		for _, lang := range builtInLanguages {
			t.Run(email.ID+"/"+lang, func(t *testing.T) {
				text, ok := email.BuiltIn[lang]
				require.True(t, ok)
				assert.Empty(t, email.Check(text))
				assert.NotEmpty(t, text.Subject)
				assert.Equal(t, email.HasButton(), text.ButtonLabel != "", "a button label exactly when the email offers the button")

				rendered, err := email.Render(lang, text, testValues, testLook)
				require.NoError(t, err)
				assert.NotContains(t, string(rendered.Body), "{{", "every placeholder is replaced")
				assert.NotContains(t, rendered.Subject, "{{")
			})
		}
	}
}

// The password reset link, in each built-in language: its subject, its button's label, its
// greeting and its expiry sentence, which reads the link's lifetime in that language.
func TestPasswordResetLink_InEachLanguage(t *testing.T) {
	assert.Equal(t, "password_reset_link", PasswordResetLink.ID)
	assert.Equal(t, []Placeholder{{Name: AppName}, {Name: Name}, {Name: Link, Required: true}, {Name: Button}, {Name: Expiry}},
		PasswordResetLink.Placeholders)

	for _, tc := range []struct {
		lang, subject, button, greeting, sentence, expiry string
	}{
		{"en", "Password reset", "Reset password", "Hello Ana,", "You can reset your password by clicking the link below:",
			"The link expires in 5 minutes."},
		{"de", "Passwort zurücksetzen", "Passwort zurücksetzen", "Guten Tag Ana,",
			"öffnen Sie diesen Link, um Ihr Passwort zurückzusetzen:", "Der Link läuft nach 5 Minuten ab."},
		{"es", "Restablecimiento de contraseña", "Restablecer contraseña", "Hola, Ana:",
			"Para restablecer tu contraseña, abre este enlace:", "El enlace caduca en 5 minutos."},
		{"fr", "Réinitialisation du mot de passe", "Réinitialiser le mot de passe", "Bonjour Ana,",
			"Pour réinitialiser votre mot de passe, cliquez sur le lien ci-dessous :", "Le lien expire dans 5 minutes."},
		{"id", "Atur ulang kata sandi", "Atur ulang kata sandi", "Halo Ana,",
			"Anda dapat mengatur ulang kata sandi Anda melalui tautan di bawah ini:", "Tautan ini kedaluwarsa dalam 5 menit."},
		{"it", "Reimpostazione della password", "Reimposta la password", "Ciao Ana,",
			"Per reimpostare la password, apri questo link:", "Il link scade tra 5 minuti."},
		{"ja", "パスワードのリセット", "パスワードをリセット", "Ana 様",
			"以下のリンクから、パスワードをリセットできます。", "このリンクの有効期限は 5 分です。"},
		{"pl", "Resetowanie hasła", "Zresetuj hasło", "Dzień dobry Ana,",
			"Aby zresetować hasło, kliknij poniższy link:", "Link wygaśnie za 5 minut."},
		{"pt-BR", "Redefinição de senha", "Redefinir senha", "Olá Ana,",
			"Você pode redefinir sua senha clicando no link abaixo:", "O link expira em 5 minutos."},
		{"ru", "Сброс пароля", "Сбросить пароль", "Здравствуйте, Ana!",
			"Чтобы сбросить пароль, перейдите по ссылке ниже:", "Срок действия ссылки истечет через 5 минут."},
		{"sw", "Weka upya nenosiri", "Weka upya nenosiri", "Habari Ana,",
			"Unaweza kuweka upya nenosiri lako kwa kubofya kiungo kilicho hapa chini:", "Kiungo hiki kitakoma kufanya kazi baada ya muda wa dakika 5."},
		{"ko", "비밀번호 재설정", "비밀번호 재설정", "Ana 님, 안녕하세요.",
			"아래 링크를 클릭하여 비밀번호를 재설정할 수 있습니다.", "이 링크는 5분 후에 만료됩니다."},
		{"hi", "पासवर्ड रीसेट", "पासवर्ड रीसेट करें", "नमस्ते Ana,",
			"अपना पासवर्ड रीसेट करने के लिए नीचे दिए गए लिंक पर क्लिक करें:", "यह लिंक 5 मिनट में समाप्त हो जाएगा।"},
		{"zh-Hans", "重置密码", "重置密码", "Ana，您好：", "您可以点击下面的链接重置密码：", "该链接将在5分钟后过期。"},
		// Arabic, read right to left, sets each value apart in a span of its direction: the name and
		// the URL left to right, the lifetime, written in Arabic, right to left (#936 decision 5).
		{"ar", "إعادة تعيين كلمة المرور", "إعادة تعيين كلمة المرور", `مرحبًا <span dir="ltr">Ana</span>،`,
			"يمكنك إعادة تعيين كلمة المرور عبر الرابط أدناه:", `تنتهي صلاحية الرابط خلال <span dir="rtl">5 دقائق</span>.`},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			text := PasswordResetLink.BuiltIn[tc.lang]
			assert.Equal(t, tc.subject, text.Subject)
			assert.Equal(t, tc.button, text.ButtonLabel)

			rendered, err := PasswordResetLink.Render(tc.lang, text, testValues, testLook)
			require.NoError(t, err)
			body := string(rendered.Body)
			assert.Equal(t, tc.subject, rendered.Subject)
			assert.True(t, strings.HasPrefix(body, "<p>"+tc.greeting+"</p>\n"), body)
			assert.Contains(t, body, "<p>"+tc.sentence+"</p>\n")
			assert.Contains(t, body, "<p>"+tc.expiry+"</p>\n")
			assert.Contains(t, body, ">"+tc.button+"</a>", "the button is labelled")
			assert.Contains(t, body, "<p>"+writtenLink(tc.lang)+"</p>", "the URL is written out, to copy")
			assert.Contains(t, body, "<strong>", "the warning sentence stays bold")
			assert.Contains(t, body, signature(tc.lang), "signed with the app name")
		})
	}
}

// The expiry reads as a duration with its unit in the email's language, the unit's name the one of
// the count's CLDR plural category there (#665 decision 2): one for 1, and for 0 in French and
// Portuguese (Brazil), which no lifetime is but CLDR's tables give; other for every other count.
func TestRender_TheExpiryInEachLanguage(t *testing.T) {
	for _, tc := range []struct {
		lang     string
		duration time.Duration
		want     string
	}{
		{"en", 5 * time.Minute, "5 minutes"},
		{"en", time.Minute, "1 minute"},
		{"en", 2 * time.Minute, "2 minutes"},
		{"en", 21 * time.Minute, "21 minutes"},
		{"en", 22 * time.Minute, "22 minutes"},
		{"en", 101 * time.Minute, "101 minutes"},
		{"en", 0, "0 minutes"},
		{"en", 24 * time.Hour, "24 hours"},
		{"en", time.Hour, "1 hour"},
		{"en", 2 * time.Hour, "2 hours"},
		{"en", 21 * time.Hour, "21 hours"},
		{"en", 90 * time.Minute, "90 minutes"},
		{"en", 61 * time.Second, "2 minutes"},
		{"de", 5 * time.Minute, "5 Minuten"},
		{"de", time.Minute, "1 Minute"},
		{"de", 21 * time.Minute, "21 Minuten"},
		{"de", 0, "0 Minuten"},
		{"de", 24 * time.Hour, "24 Stunden"},
		{"de", time.Hour, "1 Stunde"},
		{"de", 21 * time.Hour, "21 Stunden"},
		{"es", 5 * time.Minute, "5 minutos"},
		{"es", time.Minute, "1 minuto"},
		{"es", 21 * time.Minute, "21 minutos"},
		{"es", 0, "0 minutos"},
		{"es", 24 * time.Hour, "24 horas"},
		{"es", time.Hour, "1 hora"},
		{"fr", 5 * time.Minute, "5 minutes"},
		{"fr", time.Minute, "1 minute"},
		{"fr", 2 * time.Minute, "2 minutes"},
		{"fr", 21 * time.Minute, "21 minutes"},
		{"fr", 0, "0 minute"},
		{"fr", 24 * time.Hour, "24 heures"},
		{"fr", time.Hour, "1 heure"},
		{"fr", 2 * time.Hour, "2 heures"},
		{"id", 5 * time.Minute, "5 menit"},
		{"id", time.Minute, "1 menit"},
		{"id", 24 * time.Hour, "24 jam"},
		{"id", time.Hour, "1 jam"},
		{"id", 90 * time.Minute, "90 menit"},
		{"it", 5 * time.Minute, "5 minuti"},
		{"it", time.Minute, "1 minuto"},
		{"it", 21 * time.Minute, "21 minuti"},
		{"it", 0, "0 minuti"},
		{"it", 24 * time.Hour, "24 ore"},
		{"it", time.Hour, "1 ora"},
		// Japanese has one form, other, and a space between the number and its unit (#662 decision 6).
		{"ja", 5 * time.Minute, "5 分"},
		{"ja", time.Minute, "1 分"},
		{"ja", 30 * time.Minute, "30 分"},
		{"ja", 0, "0 分"},
		{"ja", 90 * time.Minute, "90 分"},
		{"ja", time.Hour, "1 時間"},
		{"ja", 24 * time.Hour, "24 時間"},
		{"ja", 48 * time.Hour, "48 時間"},
		// Polish writes the unit in the accusative the expiry sentences take (#665 decision 3): one
		// for 1, few for 2 to 4 and 22 to 24, many for 0, 5 to 21 and 25 on.
		{"pl", time.Minute, "1 minutę"},
		{"pl", 2 * time.Minute, "2 minuty"},
		{"pl", 4 * time.Minute, "4 minuty"},
		{"pl", 5 * time.Minute, "5 minut"},
		{"pl", 12 * time.Minute, "12 minut"},
		{"pl", 21 * time.Minute, "21 minut"},
		{"pl", 22 * time.Minute, "22 minuty"},
		{"pl", 0, "0 minut"},
		{"pl", time.Hour, "1 godzinę"},
		{"pl", 2 * time.Hour, "2 godziny"},
		{"pl", 5 * time.Hour, "5 godzin"},
		{"pl", 24 * time.Hour, "24 godziny"},
		{"pl", 48 * time.Hour, "48 godzin"},
		{"pt-BR", 5 * time.Minute, "5 minutos"},
		{"pt-BR", time.Minute, "1 minuto"},
		{"pt-BR", 2 * time.Minute, "2 minutos"},
		{"pt-BR", 0, "0 minuto"},
		{"pt-BR", 24 * time.Hour, "24 horas"},
		{"pt-BR", time.Hour, "1 hora"},
		// Russian writes the unit in the accusative the expiry sentences take (#666 decision 5): one
		// for 1, 21 and 31, few for 2 to 4 and 22 to 24, many for 0, 5 to 20 and 25 to 30.
		{"ru", time.Minute, "1 минуту"},
		{"ru", 2 * time.Minute, "2 минуты"},
		{"ru", 4 * time.Minute, "4 минуты"},
		{"ru", 5 * time.Minute, "5 минут"},
		{"ru", 11 * time.Minute, "11 минут"},
		{"ru", 21 * time.Minute, "21 минуту"},
		{"ru", 22 * time.Minute, "22 минуты"},
		{"ru", 25 * time.Minute, "25 минут"},
		{"ru", 0, "0 минут"},
		{"ru", time.Hour, "1 час"},
		{"ru", 2 * time.Hour, "2 часа"},
		{"ru", 5 * time.Hour, "5 часов"},
		{"ru", 21 * time.Hour, "21 час"},
		{"ru", 24 * time.Hour, "24 часа"},
		{"ru", 48 * time.Hour, "48 часов"},
		// Simplified Chinese has one form, other, and joins the number to its unit (#663 decision 4).
		{"zh-Hans", 5 * time.Minute, "5分钟"},
		{"zh-Hans", time.Minute, "1分钟"},
		{"zh-Hans", 30 * time.Minute, "30分钟"},
		{"zh-Hans", 0, "0分钟"},
		{"zh-Hans", 90 * time.Minute, "90分钟"},
		{"zh-Hans", time.Hour, "1小时"},
		{"zh-Hans", 24 * time.Hour, "24小时"},
		{"zh-Hans", 48 * time.Hour, "48小时"},
		// Korean has one name per unit, other, joined to its number as Korean writes a number with
		// its counter: "30분", "24시간".
		{"ko", 5 * time.Minute, "5분"},
		{"ko", time.Minute, "1분"},
		{"ko", 30 * time.Minute, "30분"},
		{"ko", 0, "0분"},
		{"ko", 90 * time.Minute, "90분"},
		{"ko", time.Hour, "1시간"},
		{"ko", 24 * time.Hour, "24시간"},
		{"ko", 48 * time.Hour, "48시간"},
		// Hindi writes the unit in the form that stands before a postposition, as its expiry sentences
		// put one after it ("यह लिंक 1 घंटे में समाप्त हो जाएगा।"), so मिनट and घंटे under one, which
		// covers 0 and 1, and under other alike, joined to the number with a space (#670 decision 7).
		{"hi", 5 * time.Minute, "5 मिनट"},
		{"hi", time.Minute, "1 मिनट"},
		{"hi", 30 * time.Minute, "30 मिनट"},
		{"hi", 0, "0 मिनट"},
		{"hi", 90 * time.Minute, "90 मिनट"},
		{"hi", time.Hour, "1 घंटे"},
		{"hi", 2 * time.Hour, "2 घंटे"},
		{"hi", 24 * time.Hour, "24 घंटे"},
		{"hi", 48 * time.Hour, "48 घंटे"},
		// Arabic's names follow خلال, as its sentences put them ("خلال 24 ساعة"): one and two are
		// whole phrases with no digit, the dual in the form after a preposition, and every other count
		// writes its digit, a space and the name of its category (#667 decision 8).
		{"ar", time.Minute, "دقيقة واحدة"},
		{"ar", 2 * time.Minute, "دقيقتين"},
		{"ar", 5 * time.Minute, "5 دقائق"},
		{"ar", 30 * time.Minute, "30 دقيقة"},
		{"ar", 0, "0 دقيقة"},
		{"ar", 3 * time.Minute, "3 دقائق"},
		{"ar", 10 * time.Minute, "10 دقائق"},
		{"ar", 11 * time.Minute, "11 دقيقة"},
		{"ar", 90 * time.Minute, "90 دقيقة"},
		{"ar", 100 * time.Minute, "100 دقيقة"},
		{"ar", 101 * time.Minute, "101 دقيقة"},
		{"ar", 102 * time.Minute, "102 دقيقة"},
		{"ar", 103 * time.Minute, "103 دقائق"},
		{"ar", time.Hour, "ساعة واحدة"},
		{"ar", 2 * time.Hour, "ساعتين"},
		{"ar", 3 * time.Hour, "3 ساعات"},
		{"ar", 24 * time.Hour, "24 ساعة"},
		{"ar", 48 * time.Hour, "48 ساعة"},
		{"ar", 102 * time.Hour, "102 ساعة"},
		// Swahili writes the unit before the number with a space ("dakika 5", "saa 24"), using one
		// for 1 and other for 0 and all counts above 1 (#1182 decision 4).
		{"sw", time.Minute, "dakika 1"},
		{"sw", 5 * time.Minute, "dakika 5"},
		{"sw", 24 * time.Minute, "dakika 24"},
		{"sw", 30 * time.Minute, "dakika 30"},
		{"sw", 0, "dakika 0"},
		{"sw", 61 * time.Second, "dakika 2"},
		{"sw", 90 * time.Minute, "dakika 90"},
		{"sw", time.Hour, "saa 1"},
		{"sw", 5 * time.Hour, "saa 5"},
		{"sw", 24 * time.Hour, "saa 24"},
		{"sw", 48 * time.Hour, "saa 48"},
		// A language with no unit names reads English's, by English's rule, even where its own
		// rule differs: French Canadian's 0 is one, English's other.
		{"nl", time.Minute, "1 minute"},
		{"nl", 24 * time.Hour, "24 hours"},
		{"fr-CA", 0, "0 minutes"},
		{"fr-CA", time.Minute, "1 minute"},
	} {
		t.Run(tc.lang+"/"+tc.want, func(t *testing.T) {
			values := testValues
			values.Expiry = tc.duration
			rendered, err := everything.Render(tc.lang, Text{Subject: "{{expiry}}", ButtonLabel: "Go", Body: "{{expiry}}"}, values, testLook)
			require.NoError(t, err)
			subject, body := tc.want, "<p>"+tc.want+"</p>\n"
			if tc.lang == "ar" { // read right to left, so the value is set apart by its own direction (#936 decision 5)
				subject, body = fsi+tc.want+pdi, `<p><span dir="rtl">`+tc.want+"</span></p>\n"
			}
			assert.Equal(t, subject, rendered.Subject)
			assert.Equal(t, body, string(rendered.Body))
		})
	}
}

// A language whose expiry entry sets expiryUnitFirst writes the unit before the number in both
// subjects and bodies, using its own join and plural categories while keeping rounding, exact
// hours and whole phrases intact (#1182 decision 4).
func TestRender_TheExpiryInUnitFirstOrder(t *testing.T) {
	const (
		spacedLang = "en-x-unitfirst"
		tightLang  = "en-x-unitfirsttight"
		wholeLang  = "en-x-unitfirstwhole"
	)
	expiryLanguages[spacedLang] = expiryNames{
		order: expiryUnitFirst,
		join:  " ",
		units: map[string]expiryUnit{
			"one":   {"min", "hr"},
			"other": {"mins", "hrs"},
		},
	}
	expiryLanguages[tightLang] = expiryNames{
		order: expiryUnitFirst,
		join:  "",
		units: map[string]expiryUnit{
			"one":   {"min", "hr"},
			"other": {"mins", "hrs"},
		},
	}
	expiryLanguages[wholeLang] = expiryNames{
		order: expiryUnitFirst,
		join:  " ",
		units: map[string]expiryUnit{
			"one":   {"one minute", "one hour"},
			"other": {"mins", "hrs"},
		},
	}
	expiryWholePhrases[wholeLang] = []string{"one"}
	t.Cleanup(func() {
		delete(expiryLanguages, spacedLang)
		delete(expiryLanguages, tightLang)
		delete(expiryLanguages, wholeLang)
		delete(expiryWholePhrases, wholeLang)
	})

	for _, tc := range []struct {
		lang     string
		duration time.Duration
		want     string
	}{
		{spacedLang, time.Minute, "min 1"},
		{spacedLang, 5 * time.Minute, "mins 5"},
		{spacedLang, 24 * time.Minute, "mins 24"},
		{spacedLang, 0, "mins 0"},
		{spacedLang, 61 * time.Second, "mins 2"},
		{spacedLang, 90 * time.Minute, "mins 90"},
		{spacedLang, time.Hour, "hr 1"},
		{spacedLang, 5 * time.Hour, "hrs 5"},
		{spacedLang, 24 * time.Hour, "hrs 24"},
		{tightLang, 5 * time.Minute, "mins5"},
		{tightLang, 24 * time.Hour, "hrs24"},
		{wholeLang, time.Minute, "one minute"},
		{wholeLang, time.Hour, "one hour"},
		{wholeLang, 5 * time.Minute, "mins 5"},
	} {
		t.Run(tc.lang+"/"+tc.want, func(t *testing.T) {
			values := testValues
			values.Expiry = tc.duration
			rendered, err := everything.Render(tc.lang, Text{
				Subject:     "Valid for {{expiry}}",
				ButtonLabel: "Go",
				Body:        "Expires in {{expiry}}.",
			}, values, testLook)
			require.NoError(t, err)
			assert.Equal(t, "Valid for "+tc.want, rendered.Subject)
			assert.Equal(t, "<p>Expires in "+tc.want+".</p>\n", string(rendered.Body))
		})
	}
}

// Each language's units name exactly the plural categories its whole counts reach, so every count
// finds its name and no name waits on a count that never comes, and each entry states a known order.
func TestExpiryUnits_NameEachCategoryTheLanguagesCountsReach(t *testing.T) {
	require.ElementsMatch(t, Languages, slices.Collect(maps.Keys(expiryLanguages)), "every email language has its unit names")
	for _, lang := range Languages {
		order := expiryLanguages[lang].order
		assert.Truef(t, order == expiryNumberFirst || order == expiryUnitFirst, "%s's expiry order %q is known", lang, order)
		reached := map[string]bool{}
		for count := 0; count <= 1000; count++ {
			reached[i18n.PluralCategory(lang, count)] = true
		}
		units := expiryLanguages[lang].units
		assert.ElementsMatch(t, slices.Collect(maps.Keys(reached)), slices.Collect(maps.Keys(units)), "%s's unit names", lang)
		for category, unit := range units {
			assert.NotEmpty(t, unit.minute, "%s %s minute", lang, category)
			assert.NotEmpty(t, unit.hour, "%s %s hour", lang, category)
		}
	}
}

// Each category whose unit names are the whole phrase, with no digit, is reached by exactly one whole
// count in its language, so its words never stand for another count: Arabic's one is 1 alone and its
// two 2 alone, while 101 and 102 are other (#667 decision 8).
func TestExpiryWholePhrases_AreCategoriesOneCountReaches(t *testing.T) {
	require.NotEmpty(t, expiryWholePhrases)
	for lang, categories := range expiryWholePhrases {
		require.Containsf(t, expiryLanguages, lang, "%s is an email language", lang)
		for _, category := range categories {
			assert.Containsf(t, expiryLanguages[lang].units, category, "%s names its %s units", lang, category)
			var reached []int
			for count := 0; count <= 2000; count++ {
				if i18n.PluralCategory(lang, count) == category {
					reached = append(reached, count)
				}
			}
			assert.Lenf(t, reached, 1, "%s's %s is reached by %v", lang, category, reached)
		}
	}
}

// The recipient's language picks one of the built-in languages as an email's copy was picked
// before: a regional variant reads its language's text, and a language with none reads English.
func TestLanguage_MatchesTheRecipientsLanguage(t *testing.T) {
	for locale, want := range map[string]string{
		"en": "en", "en-GB": "en", "de": "de", "de-AT": "de", "es-MX": "es", "fr-CA": "fr", "fr-CH": "fr",
		"it-CH": "it", "id": "id", "id-ID": "id", "in": "id", "ms": "en", "pt-BR": "pt-BR", "pt": "pt-BR", "nl": "en", "sv-SE": "en", "": "en", "not a tag!": "en",
		"pt-PT": "pt-BR", "pl": "pl", "pl-PL": "pl",
		"ru": "ru", "ru-RU": "ru", "ru-KZ": "ru", "ru-UA": "ru",
		// Ukrainian reads English, not Russian, though the matcher rates them close.
		"uk": "en", "uk-UA": "en",
		"ja": "ja", "ja-JP": "ja",
		"zh": "zh-Hans", "zh-CN": "zh-Hans", "zh-SG": "zh-Hans", "zh-Hans": "zh-Hans", "zh-Hans-HK": "zh-Hans",
		"ko": "ko", "ko-KR": "ko", "ko-KP": "ko",
		"hi": "hi", "hi-IN": "hi",
		"sw": "sw", "sw-KE": "sw", "sw-TZ": "sw", "sw-UG": "sw", "sw-CD": "sw",
		"ar": "ar", "ar-EG": "ar",
		// Marathi, Gujarati, Sanskrit, Nepali, Bhojpuri and romanized Hindi read English, not Hindi.
		"mr": "en", "gu": "en", "sa": "en", "ne": "en", "bho": "en", "hi-Latn": "en",
		// Traditional Chinese reads English, not Japanese or Simplified Chinese.
		"zh-TW": "en", "zh-HK": "en", "zh-Hant": "en",
		// A language with no text reads English, never a neighbour the matcher rates close: Galician
		// and Basque would otherwise read Spanish.
		"gl": "en", "eu": "en",
	} {
		t.Run(locale, func(t *testing.T) {
			assert.Equal(t, want, Language(locale))
		})
	}
}

// {{name}} is never empty: a user with no name is greeted by the address the email is sent to.
func TestRecipientName_FallsBackToTheAddress(t *testing.T) {
	assert.Equal(t, "Ana Silva", RecipientName("Ana Silva", "ana@example.com"))
	assert.Equal(t, "ana@example.com", RecipientName("", "ana@example.com"))
	assert.Equal(t, "ana@example.com", RecipientName("  ", "ana@example.com"))
}

// Every email's built-in English text says "sign in" and "sign out" as verbs and "sign-in" as the
// noun, never login or logout, matching the English catalog's glossary rule (#519, #1106).
func TestBuiltIns_EnglishSaysSignInAndSignOut(t *testing.T) {
	for _, email := range BuiltIns() {
		text, ok := email.BuiltIn["en"]
		if !assert.Truef(t, ok, "%s has English text", email.ID) {
			continue
		}
		for part, value := range map[string]string{"subject": text.Subject, "body": text.Body, "button label": text.ButtonLabel} {
			assert.Falsef(t, saysLogInOrOut(value), "%s: the English %s says %q; English emails say sign in, sign out and sign-in", email.ID, part, value)
		}
	}
}

// Local equivalent of the English catalog's login/logout matcher in core/i18n's test code, which
// lives in another module and cannot be imported here. Protocol values (prompt=login, login_hint,
// SMTP LOGIN, Back-channel logout, URL paths such as /auth/logout) are excluded.
var (
	logInOrOut        = regexp.MustCompile(`(?i)(?:^|[^=\w])log(?:ged|ging)?(?:[ -]?|\s+(?:you|them|me|us)\s+)(?:in|out)\b`)
	smtpMechanisms    = regexp.MustCompile(`\b(?:PLAIN|LOGIN|CRAM-MD5)\b`)
	backchannelLogout = regexp.MustCompile(`(?i)\bback-channel logout\b`)
	urlPaths          = regexp.MustCompile(`(?:^|[\s("'])/[\w.-]+(?:/[\w.-]+)*`)
)

func saysLogInOrOut(v string) bool {
	v = urlPaths.ReplaceAllString(v, " ")
	return logInOrOut.MatchString(backchannelLogout.ReplaceAllString(smtpMechanisms.ReplaceAllString(v, ""), ""))
}

func TestSaysLogInOrOut(t *testing.T) {
	for _, v := range []string{
		"You can login by clicking the link below:", "Login", "Logout", "Are you sure you want to logout?",
		"Log in", "log-in page", "Log out now", "Logged out", "You have been logged out.",
		"while logging in", "the application that logged you out", "the back-channel logout URI, then logout",
		"Log out, then call /auth/logout", "sign in/logout",
	} {
		assert.Truef(t, saysLogInOrOut(v), "%q should match", v)
	}
	for _, v := range []string{
		"You can sign in by clicking the link below:", "Sign in", "Sign out", "the sign-in page",
		"You have been signed out.", "prompt=login", "login_hint", "catalogue", "logo uploads",
		"the audit log is", "logged into the audit log", "PLAIN, LOGIN or CRAM-MD5",
		"Back-channel logout URI", "calls /auth/token, /auth/revoke, /auth/logout or /userinfo", "(/auth/logout)",
	} {
		assert.Falsef(t, saysLogInOrOut(v), "%q should not match", v)
	}
}

// Local copy of the French and Italian typography checkers from core/i18n's test code, which lives
// in another module and cannot be imported here (#1106 decision 2).
var (
	emailHTMLTagPattern         = regexp.MustCompile(`</?[A-Za-z][A-Za-z0-9-]*(?:\s+[^>]*)?>`)
	emailPlaceholderPattern     = regexp.MustCompile(`\{\{\s*\.?[A-Za-z_][A-Za-z0-9_]*\s*\}\}`)
	emailFrenchURLPattern       = regexp.MustCompile(`https?://(?:[^\s\p{Z}<>«»"'()\[\]]*[^\s\p{Z}<>«»"'()\[\].,;:?!])?`)
	emailFrenchHostPortPattern  = regexp.MustCompile(`\b(?:localhost|myapp|app|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+):\d{1,5}\b`)
	emailFrenchSchemePattern    = regexp.MustCompile(`\b(?:https?|data):`)
	emailFrenchIPv6Pattern      = regexp.MustCompile(`\[[0-9A-Fa-f:]+\]`)
	emailFrenchScopePattern     = regexp.MustCompile(`\b(?:authserver:[A-Za-z][A-Za-z0-9_-]*|resource:permission)\b`)
	emailFrenchTimeRatioPattern = regexp.MustCompile(`\b\d+(?:[.,]\d+)?:\d+(?::\d+)?\b`)
)

func stripFrenchNonProse(s string) string {
	s = emailHTMLTagPattern.ReplaceAllString(s, "X")
	s = emailPlaceholderPattern.ReplaceAllString(s, "X")
	s = emailFrenchURLPattern.ReplaceAllString(s, "X")
	s = emailFrenchHostPortPattern.ReplaceAllString(s, "X")
	s = emailFrenchSchemePattern.ReplaceAllString(s, "X")
	s = emailFrenchIPv6Pattern.ReplaceAllString(s, "X")
	s = emailFrenchScopePattern.ReplaceAllString(s, "X")
	s = emailFrenchTimeRatioPattern.ReplaceAllString(s, "X")
	return s
}

func frenchTypographyError(s string) string {
	cleaned := stripFrenchNonProse(s)
	if strings.ContainsRune(cleaned, '\'') {
		return "straight apostrophe (') in French prose; use curly ’"
	}
	runes := []rune(cleaned)
	for i, r := range runes {
		switch r {
		case ':', '?', '!', ';', '»':
			if i == 0 || runes[i-1] != '\u00a0' || (i >= 2 && unicode.IsSpace(runes[i-2])) {
				return "expected a single U+00A0 before " + string(r) + " in " + string(runes[max(0, i-8):min(len(runes), i+3)])
			}
		case '«':
			if i+1 >= len(runes) || runes[i+1] != '\u00a0' || (i+2 < len(runes) && unicode.IsSpace(runes[i+2])) {
				return "expected a single U+00A0 after « in " + string(runes[i:min(len(runes), i+10)])
			}
		}
	}
	return ""
}

func italianTypographyError(s string) string {
	if strings.ContainsRune(s, '’') {
		return "curly apostrophe (’) in Italian text; use straight '"
	}
	return ""
}

type typographyEmailRule struct {
	lang  string
	check func(string) string
}

// typographyEmailRules pairs each language that has a built-in email typography rule with its
// checker.
var typographyEmailRules = []typographyEmailRule{
	{lang: "fr", check: frenchTypographyError},
	{lang: "it", check: italianTypographyError},
}

// TestBuiltIns_Typography holds the French and Italian built-in emails to their typography rules
// (#1106 decision 2).
func TestBuiltIns_Typography(t *testing.T) {
	for _, rule := range typographyEmailRules {
		t.Run(rule.lang, func(t *testing.T) {
			for _, email := range BuiltIns() {
				text, ok := email.BuiltIn[rule.lang]
				if !assert.Truef(t, ok, "%s has %s text", email.ID, rule.lang) {
					continue
				}
				for part, val := range map[string]string{"subject": text.Subject, "body": text.Body, "button label": text.ButtonLabel} {
					errMsg := rule.check(val)
					assert.Emptyf(t, errMsg, "%s: %s %s fails typography rule (%s): %q", email.ID, rule.lang, part, errMsg, val)
				}
			}
		})
	}
}

func TestFrenchTypography(t *testing.T) {
	for _, v := range []string{
		"ici:",
		"ici :",
		"ici\u202f:",
		"« Mot de passe oublié ? »",
		"Codes restants : {{codes_left}}.",
		"Bienvenue !",
		"l'authentification",
		"Voir https://myapp:8080 ici : fin",
		"Ici \u00a0:",
		"Ici\u00a0\u00a0:",
		"«\u00a0 texte\u00a0»",
		"Voir https://myapp:8080 ?",
		"Voir https://myapp:8080\u202f?",
		"Temps restant:30 secondes.",
		"Le r\u00e9sultat reste tel: inchang\u00e9.",
	} {
		assert.NotEmptyf(t, frenchTypographyError(v), "%q breaks French typography", v)
	}
	for _, v := range []string{
		"ici\u00a0: {{link}}",
		"«\u00a0Mot de passe oublié\u00a0?\u00a0»",
		"Codes restants\u00a0: {{codes_left}}.",
		"Bienvenue\u00a0!",
		"l’authentification",
		"Voir https://myapp:8080 ici\u00a0: fin",
		"Voir https://myapp:8080\u00a0?",
		"Essayez myapp:8080.",
		"Essayez app:3000 ou localhost:8080.",
		"Temps restant\u00a0: 30 secondes.",
		"Une erreur\u00a0: <span class='text-error'>{{name}}</span>.",
		"authserver:manage et prompt=consent à 15:04",
	} {
		assert.Emptyf(t, frenchTypographyError(v), "%q keeps French typography", v)
	}
}

func TestItalianTypography(t *testing.T) {
	for _, v := range []string{"un’email di prova", "l’invio"} {
		assert.NotEmptyf(t, italianTypographyError(v), "%q breaks Italian typography", v)
	}
	for _, v := range []string{"un'email di prova", "l'invio", "Ti diamo il benvenuto!"} {
		assert.Emptyf(t, italianTypographyError(v), "%q keeps Italian typography", v)
	}
}

// Every email's built-in Russian text writes е, never ё (#666 decision 4): in its subject, its body
// and its button's label.
func TestBuiltIns_RussianWritesENeverYo(t *testing.T) {
	for _, email := range BuiltIns() {
		text, ok := email.BuiltIn["ru"]
		if !assert.Truef(t, ok, "%s has Russian text", email.ID) {
			continue
		}
		for part, value := range map[string]string{"subject": text.Subject, "body": text.Body, "button label": text.ButtonLabel} {
			assert.Falsef(t, spellsYo(value), "%s: the Russian %s says %q; Russian is written with е, never ё", email.ID, part, value)
		}
	}
}

// spellsYo reports whether s holds ё or Ё, as one character or as е and its combining diaeresis.
func spellsYo(s string) bool {
	return strings.ContainsAny(s, "ёЁ") || strings.Contains(s, "е\u0308") || strings.Contains(s, "Е\u0308")
}

func TestSpellsYo(t *testing.T) {
	for _, v := range []string{"Срок истёк.", "ЁЛКА", "е\u0308ще"} {
		assert.Truef(t, spellsYo(v), "%q spells ё", v)
	}
	for _, v := range []string{"Срок истек.", "Еще раз", "Hello"} {
		assert.Falsef(t, spellsYo(v), "%q does not spell ё", v)
	}
}

// Every email's built-in Korean text puts a noun between a placeholder and a particle whose form
// depends on the sound before it, and never writes both forms ("을(를)"), in its subject, its body
// and its button's label (#664 decision 4): the email cannot know the last sound of the name,
// address or app name a placeholder holds.
func TestBuiltIns_KoreanPutsANounBetweenAPlaceholderAndATwoFormParticle(t *testing.T) {
	for _, email := range BuiltIns() {
		text, ok := email.BuiltIn["ko"]
		if !assert.Truef(t, ok, "%s has Korean text", email.ID) {
			continue
		}
		for part, value := range map[string]string{"subject": text.Subject, "body": text.Body, "button label": text.ButtonLabel} {
			assert.Emptyf(t, twoFormParticle(value), "%s: the Korean %s says %q; a noun stands between a placeholder and its particle, and both forms are never written", email.ID, part, value)
		}
	}
}

// placeholderThenTwoFormParticle matches a placeholder, with any closing quote or bracket after it,
// followed at once by a particle with two forms: 을/를, 이/가, 은/는, 와/과, 로/으로 and 나/이나, the
// copula's 이 included.
var placeholderThenTwoFormParticle = regexp.MustCompile(`{{\s*[A-Za-z_]+\s*}}[’”'")\]]*(?:을|를|이|가|은|는|와|과|으로|로|나)`)

// bothForms matches a particle written in both its forms: 을(를), 이(가), 은(는), 와(과), (으)로 and
// (이)나, either way round.
var bothForms = regexp.MustCompile(`[을를이가은는와과]\([을를이가은는와과]\)|\((?:으|이)\)`)

// twoFormParticle answers the first place s writes a two-form particle straight after a
// placeholder, or both forms of one, or "" when it does neither.
func twoFormParticle(s string) string {
	if m := placeholderThenTwoFormParticle.FindString(s); m != "" {
		return m
	}
	return bothForms.FindString(s)
}

func TestTwoFormParticle(t *testing.T) {
	for _, v := range []string{"{{name}}을 확인하세요.", "{{app_name}}가 보냈습니다.", "{{name}}는", "{{name}}와 함께",
		"{{link}}로 이동하세요.", "{{app_name}}으로", "{{name}}이나", "{{name}}이라는", "‘{{app_name}}’을",
		"{{ name }}을", "계정을(를)", "코드이(가)", "주소(으)로", "앱(이)나"} {
		assert.NotEmptyf(t, twoFormParticle(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"{{name}} 님, 안녕하세요.", "{{app_name}} 계정을", "{{app_name}}에서 보낸", "{{codes_left}}개 남아",
		"{{expiry}} 후에 만료됩니다.", "{{app_name}}의", "{{app_name}}도", "코드를 입력하세요: {{link}}", "client를"} {
		assert.Emptyf(t, twoFormParticle(v), "%q keeps the rule", v)
	}
}

// Every email's built-in Hindi text keeps the writing rules of #670 in its subject, its body and its
// button's label, as the Hindi catalog does, one checker per rule: a sentence ends in the danda,
// never a full stop (decision 3); the text is in NFC, with the anusvara for every nasal, never the
// chandrabindu or a half nasal before a stop of its own class, Western digits and the ए forms
// (decision 4); one word per concept, never the names decision 6 rejected; and the word आप never
// standing alone, so that no verb takes the reader's gender (decision 10).
func TestBuiltIns_HindiWritingRules(t *testing.T) {
	for _, email := range BuiltIns() {
		text, ok := email.BuiltIn["hi"]
		if !assert.Truef(t, ok, "%s has Hindi text", email.ID) {
			continue
		}
		for part, value := range map[string]string{"subject": text.Subject, "body": text.Body, "button label": text.ButtonLabel} {
			assert.Emptyf(t, hindiFullStop(value), "%s: the Hindi %s says %q; a Hindi sentence ends in the danda (।), never a full stop", email.ID, part, value)
			assert.Truef(t, inNFC(value), "%s: the Hindi %s says %q, which is not in NFC; a nukta is the letter and its mark", email.ID, part, value)
			assert.Falsef(t, writesChandrabindu(value), "%s: the Hindi %s says %q; a nasal vowel takes the anusvara (ं), never the chandrabindu (ँ)", email.ID, part, value)
			assert.Falsef(t, writesDevanagariDigit(value), "%s: the Hindi %s says %q; digits are Western (0 to 9)", email.ID, part, value)
			assert.Emptyf(t, halfNasalBeforeItsStop.FindString(value), "%s: the Hindi %s says %q; a nasal before a stop of its own class is the anusvara", email.ID, part, value)
			assert.Emptyf(t, yeSpelling.FindString(value), "%s: the Hindi %s says %q; write गए, गई, लिए, चाहिए, दिए and किए", email.ID, part, value)
			assert.Emptyf(t, hindiOtherNames.FindString(value), "%s: the Hindi %s says %q; the emails say लॉग इन, खाता, उपयोगकर्ता, एडमिन, पासवर्ड, ईमेल, सेव करें, पुष्टि and ऑथेंटिकेशन", email.ID, part, value)
			assert.Falsef(t, aapStandsAlone(value), "%s: the Hindi %s says %q; आप never stands alone, so recast the sentence as an instruction, a passive, or with आपने, आपको or आपका", email.ID, part, value)
		}
	}
}

// isDevanagariLetterOrMark reports whether r is a Devanagari letter or a mark on one: a vowel
// sign, the anusvara, the nukta or the virama, not the danda or a digit.
func isDevanagariLetterOrMark(r rune) bool {
	return unicode.Is(unicode.Devanagari, r) && (unicode.IsLetter(r) || unicode.IsMark(r))
}

// holdsDevanagari reports whether s holds a Devanagari letter, which makes it Hindi text.
func holdsDevanagari(s string) bool {
	return strings.ContainsFunc(s, isDevanagariLetterOrMark)
}

// hindiFullStop answers the first full stop in s that ends a Hindi sentence, with the word before
// it, or "" when there is none: one directly after a Devanagari letter or mark, one that ends s, a
// paragraph or a line of Hindi text, whatever stands before it, past any closing bracket, quote or
// bold marker, or one followed by white space inside a line of Hindi text, after a kept English
// term or a placeholder. A full stop inside an address, a file name or a number is not one, and
// nor is one after a number, as a numbered list item's is ("1. ").
func hindiFullStop(s string) string {
	var previous rune
	for i, r := range s {
		if r == '.' && isDevanagariLetterOrMark(previous) {
			return lastWord(s[:i+1])
		}
		previous = r
	}
	segments := append([]string{s}, strings.Split(s, "\n")...)
	segments = append(segments, strings.Split(s, "\n\n")...)
	for _, segment := range segments {
		if !holdsDevanagari(segment) {
			continue
		}
		if end := strings.TrimRight(segment, " \t\n)]\"'”’»*"); strings.HasSuffix(end, ".") {
			return lastWord(end)
		}
	}
	for _, line := range strings.Split(s, "\n") {
		if !holdsDevanagari(line) {
			continue
		}
		for i := 0; i+1 < len(line); i++ {
			if line[i] == '.' && (line[i+1] == ' ' || line[i+1] == '\t') && !isNumber(lastWord(line[:i])) {
				return lastWord(line[:i+1])
			}
		}
	}
	return ""
}

// isNumber reports whether s is a number written in Western digits alone.
func isNumber(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// lastWord is the last word of s, from the white space before it.
func lastWord(s string) string {
	return s[strings.LastIndexAny(s, " \t\n")+1:]
}

func TestHindiFullStop(t *testing.T) {
	for _, v := range []string{"आपका पासवर्ड बदल दिया गया है.", "नीचे दिए गए लिंक पर क्लिक करें. फिर पासवर्ड चुनें।",
		"**अगर यह बदलाव आपने नहीं किया है, तो एडमिन से संपर्क करें.**", "यह लिंक {{expiry}} में समाप्त हो जाएगा.",
		"{{app_name}} पर खाता बनाया गया.\n\nधन्यवाद,\n{{app_name}}", "लिंक कॉपी करें:\n{{link}}.", "कोड दर्ज करें: {{link}}.",
		"नमस्ते {{name}},\n\nखाता मिटा दिया गया है.)", "कोड {{code}}. इसे दर्ज करें।", "ईमेल ana@example.com. फिर पासवर्ड चुनें।"} {
		assert.NotEmptyf(t, hindiFullStop(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"आपका पासवर्ड बदल दिया गया है।", "नमस्ते {{name}},", "धन्यवाद,\n{{app_name}}", "{{link}}",
		"ईमेल पता ana@example.com पर भेजा गया है।", "फ़ाइल logo.png", "संस्करण 1.2.3 है।", "Hello Ana.",
		"**अगर यह बदलाव आपने नहीं किया है, तो एडमिन से संपर्क करें।**", "यह लिंक {{expiry}} में समाप्त हो जाएगा।",
		"1. लिंक खोलें।\n2. पासवर्ड चुनें।", "Hello Ana. Welcome.\nखाता बनाया गया है।"} {
		assert.Emptyf(t, hindiFullStop(v), "%q keeps the rule", v)
	}
}

// inNFC reports whether s is in Unicode's composed form, NFC, which writes a letter with a nukta as
// the letter and the nukta mark (फ़ as फ and ़), never as one of the precomposed letters U+0958 to
// U+095F.
func inNFC(s string) bool {
	return norm.NFC.IsNormalString(s)
}

func TestInNFC(t *testing.T) {
	for _, v := range []string{"फ़ाइल", "ज़रूरी", "टू-फ़ैक्टर", "café"} {
		assert.Falsef(t, inNFC(v), "%q is not in NFC", v)
	}
	for _, v := range []string{"फ़ाइल", "ज़रूरी", "पासवर्ड", "café", "Hello"} {
		assert.Truef(t, inNFC(v), "%q is in NFC", v)
	}
}

// writesChandrabindu reports whether s holds the chandrabindu (ँ), where the emails write the
// anusvara (ं). The candra of an English vowel (ॅ, ॉ) is another mark.
func writesChandrabindu(s string) bool {
	return strings.ContainsRune(s, 'ँ')
}

func TestWritesChandrabindu(t *testing.T) {
	for _, v := range []string{"यहाँ क्लिक करें", "हाँ", "नहीँ"} {
		assert.Truef(t, writesChandrabindu(v), "%q writes the chandrabindu", v)
	}
	for _, v := range []string{"यहां क्लिक करें", "हां", "लॉग इन करें", "ऑथेंटिकेटर ऐप"} {
		assert.Falsef(t, writesChandrabindu(v), "%q does not", v)
	}
}

// writesDevanagariDigit reports whether s holds a Devanagari digit (० to ९).
func writesDevanagariDigit(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= '०' && r <= '९' })
}

func TestWritesDevanagariDigit(t *testing.T) {
	for _, v := range []string{"२४ घंटे", "कोड ४८२९१५"} {
		assert.Truef(t, writesDevanagariDigit(v), "%q writes a Devanagari digit", v)
	}
	for _, v := range []string{"24 घंटे", "कोड 482915", "नमस्ते,"} {
		assert.Falsef(t, writesDevanagariDigit(v), "%q does not", v)
	}
}

// halfNasalBeforeItsStop matches a nasal consonant with the virama before a stop of its own class,
// where the emails write the anusvara: ङ् before क to घ, ञ् before च to झ, ण् before ट to ढ, न्
// before त to ध and म् before प to भ.
var halfNasalBeforeItsStop = regexp.MustCompile(`ङ्[कखगघ]|ञ्[चछजझ]|ण्[टठडढ]|न्[तथदध]|म्[पफबभ]`)

func TestHalfNasalBeforeItsStop(t *testing.T) {
	for _, v := range []string{"सम्पर्क करें", "सम्बन्धित", "अन्त में", "डण्डा", "पङ्क्ति", "चञ्चल"} {
		assert.NotEmptyf(t, halfNasalBeforeItsStop.FindString(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"संपर्क करें", "संबंधित", "अंत में", "उन्हें", "जन्म", "सम्मान", "अन्य"} {
		assert.Emptyf(t, halfNasalBeforeItsStop.FindString(v), "%q keeps the rule", v)
	}
}

// yeSpelling matches the ये and यी spellings of the verb and postposition forms the emails write
// with ए and ई: गये, गयी, लिये, चाहिये, दिये and किये.
var yeSpelling = regexp.MustCompile(`गये|गयी|लिये|चाहिये|दिये|किये`)

func TestYeSpelling(t *testing.T) {
	for _, v := range []string{"नीचे दिये गये लिंक", "के लिये", "चाहिये", "किये", "बदली गयी"} {
		assert.NotEmptyf(t, yeSpelling.FindString(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"नीचे दिए गए लिंक", "के लिए", "चाहिए", "किए", "बदली गई", "बदला गया", "दिया", "किया"} {
		assert.Emptyf(t, yeSpelling.FindString(v), "%q keeps the rule", v)
	}
}

// hindiOtherNames matches the names #670 decision 6 rejected for a concept the emails name
// otherwise, as the Hindi catalog's check does: साइन इन for लॉग इन, लॉगिन, अकाउंट for खाता, यूज़र for
// उपयोगकर्ता, व्यवस्थापक for एडमिन, कूटशब्द for पासवर्ड, ई-मेल for ईमेल, सहेजें for सेव करें, सत्यापन for
// पुष्टि and प्रमाणीकरण for ऑथेंटिकेशन. यूज़र is matched with its nukta or without it.
var hindiOtherNames = regexp.MustCompile(`साइन[ -]?इन|लॉगिन|अकाउंट|यूज\x{093C}?र|व्यवस्थापक|कूटशब्द|ई-मेल|सहेज|सत्याप(?:न|ित)|प्रमाणीकरण`)

func TestHindiOtherNames_MatchesOnlyTheOtherNames(t *testing.T) {
	for _, v := range []string{"साइन इन करें", "साइन-इन", "लॉगिन", "आपका अकाउंट", "यूज़र", "यूजर", "व्यवस्थापक से संपर्क करें", "कूटशब्द",
		"ई-मेल पता", "सहेजें", "सत्यापन कोड", "सत्यापित करें", "प्रमाणीकरण"} {
		assert.NotEmptyf(t, hindiOtherNames.FindString(v), "%q should match", v)
	}
	for _, v := range []string{"लॉग इन करें", "आपका खाता", "उपयोगकर्ता", "एडमिन से संपर्क करें", "पासवर्ड", "ईमेल पता", "पुष्टि कोड",
		"टू-फ़ैक्टर ऑथेंटिकेशन", "ऑथेंटिकेटर ऐप", "सत्य"} {
		assert.Emptyf(t, hindiOtherNames.FindString(v), "%q should not match", v)
	}
}

// aapStandsAlone reports whether s writes the word आप standing alone, with no Devanagari letter or
// mark joined to it on either side, where a verb after it would take the reader's gender. The joined
// forms आपका, आपके, आपकी, आपको, आपने, आपसे and आपमें are written as one word, so they pass.
func aapStandsAlone(s string) bool {
	const aap = "आप"
	for i := strings.Index(s, aap); i >= 0; {
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[i+len(aap):])
		if !isDevanagariLetterOrMark(before) && !isDevanagariLetterOrMark(after) {
			return true
		}
		next := strings.Index(s[i+len(aap):], aap)
		if next < 0 {
			break
		}
		i += len(aap) + next
	}
	return false
}

func TestAapStandsAlone(t *testing.T) {
	for _, v := range []string{"आप लॉग इन कर सकते हैं।", "अगर आप यह बदलाव नहीं करना चाहते थे", "आप", "अपने आप", "आपने बदला, आप देखें"} {
		assert.Truef(t, aapStandsAlone(v), "%q has आप standing alone", v)
	}
	for _, v := range []string{"आपने", "आपको", "आपका", "आपके", "आपकी", "आपसे", "आपमें", "आपको एक ईमेल मिलेगा।", "आपने अपना पासवर्ड बदला है।"} {
		assert.Falsef(t, aapStandsAlone(v), "%q has no आप standing alone", v)
	}
}

// Every email's built-in Arabic text keeps the writing rules of #667 and #1106 in its subject, its
// body and its button's label, as the Arabic catalog does, one checker per rule: no imperative
// begins a sentence and no word takes the reader's gender (decision 3); one word per concept, never
// the names decision 4 rejected; no Arabic letter touches a Latin one, and a tatweel only ends a
// particle before a kept English term (decision 5); Western digits (decision 6); Arabic's comma,
// question mark and semicolon, the hamza written, the final yeh and the alef maqsura kept apart,
// NFC, Arabic's own letters, no direction-control character and no mark but the tanween fathatan
// before an alef and the final kasratan of جارٍ and ثوانٍ (#667 decision 10, #1106 decision 7); and
// each subject begins with an Arabic letter, so a mail client that guesses its direction from its
// first letter reads it right to left (decision 10).
func TestBuiltIns_ArabicWritingRules(t *testing.T) {
	for _, email := range BuiltIns() {
		text, ok := email.BuiltIn["ar"]
		if !assert.Truef(t, ok, "%s has Arabic text", email.ID) {
			continue
		}
		assert.Truef(t, beginsWithArabicLetter(text.Subject), "%s: the Arabic subject %q begins with no Arabic letter", email.ID, text.Subject)
		for part, value := range map[string]string{"subject": text.Subject, "body": text.Body, "button label": text.ButtonLabel} {
			assert.Emptyf(t, arabicImperativeBeginsASentence(value), "%s: the Arabic %s says %q; an instruction is يرجى with a verbal noun, never an imperative", email.ID, part, value)
			assert.Emptyf(t, arabicGenderedWord(value), "%s: the Arabic %s says %q; no text takes the reader's gender: never أنت, تريد, ترغب or متأكد", email.ID, part, value)
			assert.Emptyf(t, arabicOtherNames.FindString(value), "%s: the Arabic %s says %q; the emails say كلمة المرور, البريد الإلكتروني, رمز, مسؤول, تسجيل الدخول and المصادقة الثنائية", email.ID, part, value)
			assert.Emptyf(t, arabicTouchesLatin(value), "%s: the Arabic %s says %q; a Latin word stands apart from an Arabic one", email.ID, part, value)
			assert.Emptyf(t, strayTatweel(value), "%s: the Arabic %s says %q; a tatweel only ends the article or a particle before a kept English term", email.ID, part, value)
			assert.Falsef(t, writesEasternDigit(value), "%s: the Arabic %s says %q; digits are Western (0 to 9)", email.ID, part, value)
			assert.Emptyf(t, latinPunctuationAfterArabic(value), "%s: the Arabic %s says %q; Arabic writes ، ؟ and ؛", email.ID, part, value)
			assert.Emptyf(t, hamzalessSpelling(value), "%s: the Arabic %s says %q; write the hamza (إلغاء, إعدادات, الإلكتروني, إلى, أو)", email.ID, part, value)
			assert.Emptyf(t, egyptianYehSpelling(value), "%s: the Arabic %s says %q; write في, الذي, التي, حتى and يرجى", email.ID, part, value)
			assert.Truef(t, inNFC(value), "%s: the Arabic %s says %q, which is not in NFC", email.ID, part, value)
			assert.Falsef(t, writesPresentationForm(value), "%s: the Arabic %s says %q; write the letters, never their presentation forms", email.ID, part, value)
			assert.Falsef(t, writesLookAlike(value), "%s: the Arabic %s says %q; write Arabic's ي, ك and ه, never the Persian or Urdu letters", email.ID, part, value)
			assert.Falsef(t, writesDirectionControl(value), "%s: the Arabic %s says %q; direction comes from the markup, never a typed control", email.ID, part, value)
			assert.Emptyf(t, strayVowelMark(value), "%s: the Arabic %s says %q; no vowel mark is written but the tanween fathatan before an alef (مرحبًا) and the final kasratan of جارٍ and ثوانٍ", email.ID, part, value)
		}
	}
}

// beginsWithArabicLetter reports whether the first letter of s, past any digit, space or
// punctuation, is an Arabic one; a placeholder, written in Latin letters, is a Latin one.
func beginsWithArabicLetter(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) {
			return isArabicLetter(r)
		}
	}
	return false
}

func TestBeginsWithArabicLetter(t *testing.T) {
	for _, v := range []string{"رسالة تجريبية من {{app_name}}", "إعادة تعيين كلمة المرور", "«تنبيه» من {{app_name}}"} {
		assert.Truef(t, beginsWithArabicLetter(v), "%q begins with an Arabic letter", v)
	}
	for _, v := range []string{"{{app_name}} - رسالة تجريبية", "Acme: رسالة", "", "123"} {
		assert.Falsef(t, beginsWithArabicLetter(v), "%q does not", v)
	}
}

// isArabicLetter reports whether r is a letter of the Arabic script, not its tatweel, its marks, its
// punctuation or its digits.
func isArabicLetter(r rune) bool {
	return unicode.Is(unicode.Arabic, r) && unicode.IsLetter(r)
}

// arabicWord is a run of Arabic letters with its byte offset in the text.
type arabicWord struct {
	at   int
	word string
}

// arabicWords splits s into its runs of Arabic letters; a mark, the tatweel or anything else ends
// a run.
func arabicWords(s string) []arabicWord {
	var words []arabicWord
	start := -1
	for i, r := range s {
		switch {
		case isArabicLetter(r) && start < 0:
			start = i
		case !isArabicLetter(r) && start >= 0:
			words = append(words, arabicWord{start, s[start:i]})
			start = -1
		}
	}
	if start >= 0 {
		words = append(words, arabicWord{start, s[start:]})
	}
	return words
}

// arabicPrefixes are the article and the one-letter particles Arabic writes joined to the word
// after them, alone and together, longest first.
var arabicPrefixes = []string{"وال", "فال", "بال", "كال", "ولل", "لل", "وب", "ول", "فب", "فل", "ال", "و", "ف", "ب", "ل"}

// arabicStems answers word and each word left once one of arabicPrefixes is taken off its start, so
// a rule over a word reads it with its article or a particle joined to it as well.
func arabicStems(word string) []string {
	stems := []string{word}
	for _, prefix := range arabicPrefixes {
		if stem, ok := strings.CutPrefix(word, prefix); ok && utf8.RuneCountInString(stem) > 1 {
			stems = append(stems, stem)
		}
	}
	return stems
}

// arabicImperatives are the imperatives a page would say to the reader, which take the reader's
// gender (أدخل, أدخلي): an instruction is يرجى with a verbal noun instead (#667 decision 3).
var arabicImperatives = []string{"أدخل", "اختر", "انقر", "اضغط", "احفظ", "احذف", "أضف", "اكتب", "استخدم", "افتح", "أغلق",
	"ارجع", "اذهب", "انتظر", "أعد", "حدد", "امسح", "انسخ", "الصق", "تأكد", "اطلب", "قم", "اتبع", "ألغ", "راجع", "تحقق",
	"اتصل", "جرب", "أنشئ", "اقرأ", "اسمح", "ابحث", "اترك", "أكد", "حاول", "اعرض", "أرسل", "ارفع", "أزل", "انتقل", "عد",
	"اسحب", "ضع", "اجعل", "امنح", "تجاهل", "اقبل", "ارفض", "فعل", "عطل"}

// arabicImperativeBeginsASentence answers the first of arabicImperatives that begins a sentence in
// s, at its start, after a full stop, a question or exclamation mark, a colon, a line break or ثم,
// past any quote, bracket, dash or bold marker, or "" when none does.
func arabicImperativeBeginsASentence(s string) string {
	for _, w := range arabicWords(s) {
		if !slices.Contains(arabicImperatives, w.word) {
			continue
		}
		before := strings.TrimRight(s[:w.at], " \t\"'(«*-")
		last, _ := utf8.DecodeLastRuneInString(before)
		if before == "" || strings.ContainsRune(".!؟:\n…", last) || strings.HasSuffix(before, "ثم") && !isArabicLetter(lastRuneBefore(before, "ثم")) {
			return w.word
		}
	}
	return ""
}

// lastRuneBefore is the rune of s before its suffix.
func lastRuneBefore(s, suffix string) rune {
	r, _ := utf8.DecodeLastRuneInString(strings.TrimSuffix(s, suffix))
	return r
}

func TestArabicImperativeBeginsASentence(t *testing.T) {
	for _, v := range []string{"أدخل الرمز", "أدخل الرمز.", "تم الحفظ. اختر مجموعة.", "هل تم الحفظ؟ انقر هنا", "الخطوة: اكتب اسمًا",
		"افتح الرابط ثم انقر \"حفظ\"", "**احذف** هذا", "(اختر واحدًا)", "تم.\nأدخل الرمز"} {
		assert.NotEmptyf(t, arabicImperativeBeginsASentence(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"يرجى إدخال الرمز.", "يرجى اختيار مجموعة.", "تسجيل الدخول", "حفظ", "حذف هذا الـ client؟",
		"تم حفظ التغييرات.", "أدخلت رمزًا غير صالح.", "يمكنك اختيار مجموعة.", "عدد الـ client: 3", "سجل التدقيق"} {
		assert.Emptyf(t, arabicImperativeBeginsASentence(v), "%q keeps the rule", v)
	}
}

// arabicGenderedWord answers the first word of s that takes the reader's gender whatever the
// sentence (#667 decision 3): أنت, the verbs تريد and ترغب said to the reader, and متأكد, in any of
// their forms, or "" when there is none.
func arabicGenderedWord(s string) string {
	for _, w := range arabicWords(s) {
		for _, stem := range arabicStems(w.word) {
			if stem == "أنت" || strings.Contains(stem, "تريد") || strings.Contains(stem, "ترغب") || strings.Contains(stem, "متأكد") {
				return w.word
			}
		}
	}
	return ""
}

func TestArabicGenderedWord(t *testing.T) {
	for _, v := range []string{"هل أنت متأكد؟", "وأنت", "هل تريد الحذف؟", "إذا كنت ترغبين", "متأكدة من ذلك", "ما تريده"} {
		assert.NotEmptyf(t, arabicGenderedWord(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"حذف هذا الـ client؟", "يمكنك تغييره.", "تم التأكد من العنوان.", "أنتج التطبيق رمزًا", "تأكيد", "حسابك"} {
		assert.Emptyf(t, arabicGenderedWord(v), "%q keeps the rule", v)
	}
}

// arabicOtherNames matches the names #667 decision 4 rejected for a concept the catalog names
// otherwise, as a word with any article or particle joined to it: كلمة السر for كلمة المرور,
// الإيميل for البريد الإلكتروني, كود for رمز, مشرف and أدمن for مسؤول, ولوج for تسجيل الدخول and
// بخطوتين for المصادقة الثنائية.
var arabicOtherNames = regexp.MustCompile(`(?:^|[^\p{Arabic}])(?:وال|بال|لل|ال|و|ب|ل)?(?:كلمة السر|كلمات السر|[إا]يميل|كود|كودات|أكواد|مشرف|مشرفة|مشرفين|مشرفون|[أا]دمن|ولوج|بخطوتين)(?:$|[^\p{Arabic}])`)

func TestArabicOtherNames_MatchesOnlyTheOtherNames(t *testing.T) {
	for _, v := range []string{"كلمة السر", "تغيير كلمة السر.", "الإيميل", "عنوان إيميل", "أدخل الكود", "الكود", "مشرف", "المشرفين",
		"لوحة أدمن", "الولوج", "التحقق بخطوتين", "بالكود."} {
		assert.NotEmptyf(t, arabicOtherNames.FindString(v), "%q should match", v)
	}
	for _, v := range []string{"كلمة المرور", "البريد الإلكتروني", "رمز التحقق", "رمز لمرة واحدة", "مسؤول", "المسؤولون", "لوحة الإدارة",
		"تسجيل الدخول", "المصادقة الثنائية", "سرية", "ركود"} {
		assert.Emptyf(t, arabicOtherNames.FindString(v), "%q should not match", v)
	}
}

// arabicTouchesLatin answers the first Arabic letter and Latin letter written together in s, in
// either order, or "": a kept English term stands apart, the article reaching it through a tatweel
// and a space (الـ client, never الclient) (#667 decision 5).
func arabicTouchesLatin(s string) string {
	latin := func(r rune) bool { return r < utf8.RuneSelf && unicode.IsLetter(r) }
	var previous rune
	for _, r := range s {
		if isArabicLetter(previous) && latin(r) || latin(previous) && isArabicLetter(r) {
			return string([]rune{previous, r})
		}
		previous = r
	}
	return ""
}

func TestArabicTouchesLatin(t *testing.T) {
	for _, v := range []string{"الclient", "بscope", "حذف هذا الclient؟", "clientجديد"} {
		assert.NotEmptyf(t, arabicTouchesLatin(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"الـ client", "للـ client", "بالـ scope", "لـ client", "client جديد", "تدفق authorization code",
		"Clients", "الرمز: {{.code}}", "Sign in"} {
		assert.Emptyf(t, arabicTouchesLatin(v), "%q keeps the rule", v)
	}
}

// tatweelParticles are the article and particles a tatweel may end, before a kept English term.
var tatweelParticles = []string{"ال", "لل", "بال", "وال", "فال", "كال", "ولل", "ل", "ب", "ك", "و", "ف", "وب", "ول"}

// strayTatweel answers the first tatweel in s, with what stands around it, that does not end one of
// tatweelParticles written as a word of its own and stand before a space, as in الـ client: a
// tatweel is never written to stretch a word (#667 decision 5).
func strayTatweel(s string) string {
	for i, r := range s {
		if r != 'ـ' {
			continue
		}
		start := i
		for start > 0 {
			before, size := utf8.DecodeLastRuneInString(s[:start])
			if !isArabicLetter(before) {
				break
			}
			start -= size
		}
		if !slices.Contains(tatweelParticles, s[start:i]) || !strings.HasPrefix(s[i+len("ـ"):], " ") {
			end := min(len(s), i+len("ـ")+8)
			for !utf8.ValidString(s[start:end]) {
				end--
			}
			return s[start:end]
		}
	}
	return ""
}

func TestStrayTatweel(t *testing.T) {
	for _, v := range []string{"مرحـبا", "الـclient", "الـــ client", "حـذف", "ـ client", "عن الـ", "مسؤولـ client"} {
		assert.NotEmptyf(t, strayTatweel(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"الـ client", "للـ client", "بالـ scope", "لـ client", "والـ scope", "حذف هذا الـ client؟", "مرحبًا"} {
		assert.Emptyf(t, strayTatweel(v), "%q keeps the rule", v)
	}
}

// writesEasternDigit reports whether s holds an Arabic-Indic digit (٠ to ٩) or a Persian one (۰ to
// ۹): digits are Western (#667 decision 6).
func writesEasternDigit(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= '٠' && r <= '٩' || r >= '۰' && r <= '۹' })
}

func TestWritesEasternDigit(t *testing.T) {
	for _, v := range []string{"قبل ٣ دقائق", "٢٤/١٠/٢٠٢٦", "۵ دقائق", "٠"} {
		assert.Truef(t, writesEasternDigit(v), "%q writes an Eastern digit", v)
	}
	for _, v := range []string{"قبل 3 دقائق", "24/10/2026 16:05", "حفظ"} {
		assert.Falsef(t, writesEasternDigit(v), "%q does not", v)
	}
}

// latinPunctuationAfterArabic answers the first Latin comma, question mark or semicolon written
// directly after an Arabic letter in s, with the word before it, or "": Arabic writes ، ؟ and ؛
// (#667 decision 10). One inside an address, a number or code stays.
func latinPunctuationAfterArabic(s string) string {
	var previous rune
	for i, r := range s {
		if strings.ContainsRune(",?;", r) && isArabicLetter(previous) {
			return lastWord(s[:i+1])
		}
		previous = r
	}
	return ""
}

func TestLatinPunctuationAfterArabic(t *testing.T) {
	for _, v := range []string{"حرف صغير, حرف كبير", "هل تم الحفظ?", "تم الحفظ; يمكنك المتابعة", "مرحبًا,"} {
		assert.NotEmptyf(t, latinPunctuationAfterArabic(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"حرف صغير، حرف كبير", "حذف هذا الـ client؟", "تم الحفظ؛ يمكنك المتابعة", "query, fragment, form_post",
		"https://acme.example/?a=1;b=2", "1,000", "العنوان: ana@example.com.", "مرحبًا {{name}}،"} {
		assert.Emptyf(t, latinPunctuationAfterArabic(v), "%q keeps the rule", v)
	}
}

// hamzalessSpellings are words of the catalog written without the hamza they take (إلغاء, إعدادات,
// الإلكتروني, إلى, أو and their like), and مسئول, the hamza on its other seat: the catalog writes the
// hamza (#667 decision 10). Each is read with any article or particle joined to it.
var hamzalessSpellings = []string{"الغاء", "اعدادات", "اعداد", "الكتروني", "الكترونية", "الى", "او", "اذا", "اي", "ان", "انه", "انها",
	"الا", "الان", "لان", "انشاء", "ادخال", "ارسال", "اعادة", "ازالة", "اغلاق", "اضافة", "اذن", "اذونات", "اخرى", "اخر", "اول", "اكثر",
	"اقل", "تاكيد", "اصدار", "اجراء", "اجراءات", "امان", "ادارة", "اشعار", "اشعارات", "اسفل", "اعلى", "اعلاه", "ادناه", "اساسي",
	"اسماء", "اصلي", "اخطاء", "خطا", "اعضاء", "يبدا", "تبدا", "اكد", "ايضا", "اقصى", "ادنى", "امر", "مسئول"}

// hamzalessSpelling answers the first word of s spelt as one of hamzalessSpellings, or "".
func hamzalessSpelling(s string) string {
	for _, w := range arabicWords(s) {
		for _, stem := range arabicStems(w.word) {
			if slices.Contains(hamzalessSpellings, stem) {
				return w.word
			}
		}
	}
	return ""
}

func TestHamzalessSpelling(t *testing.T) {
	for _, v := range []string{"الغاء", "الاعدادات", "البريد الالكتروني", "الى الصفحة", "نعم او لا", "اذا تم", "والغاء", "بالاعدادات",
		"الاول", "مسئول", "الان"} {
		assert.NotEmptyf(t, hamzalessSpelling(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"إلغاء", "الإعدادات", "البريد الإلكتروني", "إلى الصفحة", "نعم أو لا", "إذا تم", "الأول", "مسؤول", "الآن",
		"اسم المستخدم", "استخدام", "اختيار", "انتهاء الصلاحية", "اتصال", "كان", "الاسم", "أن", "إن", "الولاية", "ولاية"} {
		assert.Emptyf(t, hamzalessSpelling(v), "%q keeps the rule", v)
	}
}

// egyptianYehSpellings are words written with a dotless final yeh where they take the alef maqsura,
// or the other way round, as Egyptian print writes them: the catalog keeps the two apart (في, الذي,
// التي, حتى, يرجى, متى) (#667 decision 10).
var egyptianYehSpellings = []string{"فى", "الذى", "التى", "حتي", "يرجي", "متي"}

// egyptianYehSpelling answers the first word of s spelt as one of egyptianYehSpellings, or "".
func egyptianYehSpelling(s string) string {
	for _, w := range arabicWords(s) {
		for _, stem := range arabicStems(w.word) {
			if slices.Contains(egyptianYehSpellings, stem) {
				return w.word
			}
		}
	}
	return ""
}

func TestEgyptianYehSpelling(t *testing.T) {
	for _, v := range []string{"فى الصفحة", "الذى", "والتى", "حتي الآن", "يرجي الإدخال", "متي"} {
		assert.NotEmptyf(t, egyptianYehSpelling(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"في الصفحة", "الذي", "والتي", "حتى الآن", "يرجى إدخال الرمز.", "متى", "على", "إلى", "لدى", "ففي"} {
		assert.Emptyf(t, egyptianYehSpelling(v), "%q keeps the rule", v)
	}
}

// writesPresentationForm reports whether s holds an Arabic presentation form, a letter in one of
// its joined shapes (U+FB50 to U+FDFF, U+FE70 to U+FEFF), where the text holds the letter itself
// and the font joins it (#667 decision 10).
func writesPresentationForm(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r >= 0xFB50 && r <= 0xFDFF || r >= 0xFE70 && r <= 0xFEFF })
}

func TestWritesPresentationForm(t *testing.T) {
	for _, v := range []string{"ﻻ", "ﺣﻔﻆ", "ﷲ", "ﻣﺮﺣﺒﺎ"} {
		assert.Truef(t, writesPresentationForm(v), "%q writes a presentation form", v)
	}
	for _, v := range []string{"لا", "حفظ", "مرحبًا", "Sign in"} {
		assert.Falsef(t, writesPresentationForm(v), "%q does not", v)
	}
}

// writesLookAlike reports whether s holds a Persian or Urdu letter that looks like an Arabic one:
// ی for ي, ک for ك, ہ for ه, ے for ي (#667 decision 10).
func writesLookAlike(s string) bool {
	return strings.ContainsAny(s, "یکہے")
}

func TestWritesLookAlike(t *testing.T) {
	for _, v := range []string{"فی", "کلمة", "الحسابہ", "ے"} {
		assert.Truef(t, writesLookAlike(v), "%q writes a look-alike", v)
	}
	for _, v := range []string{"في", "كلمة", "الحساب", "مرحبًا"} {
		assert.Falsef(t, writesLookAlike(v), "%q does not", v)
	}
}

// writesDirectionControl reports whether s holds a character that sets direction: the marks
// (U+200E, U+200F, U+061C), the embeddings and overrides (U+202A to U+202E) and the isolates (U+2066
// to U+2069). A page's and an email's markup, and the isolation T writes around a value, set it
// (#667 decision 10).
func writesDirectionControl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool {
		return r == 0x200E || r == 0x200F || r == 0x061C || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069
	})
}

func TestWritesDirectionControl(t *testing.T) {
	for _, r := range []rune{0x200E, 0x200F, 0x061C, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069} {
		assert.Truef(t, writesDirectionControl("حفظ"+string(r)), "U+%04X sets direction", r)
	}
	for _, v := range []string{"حفظ", "الـ client", "مرحبًا {{name}}،", "\u00a0", "\u200b"} {
		assert.Falsef(t, writesDirectionControl(v), "%q does not", v)
	}
}

// isArabicMark reports whether r is a mark written on an Arabic letter: a vowel, the tanween, the
// shadda, the sukun, the superscript alef, a Quranic or extended mark.
func isArabicMark(r rune) bool {
	return r >= 0x0610 && r <= 0x061A || r >= 0x064B && r <= 0x065F || r == 0x0670 || r >= 0x06D6 && r <= 0x06ED || r >= 0x08D3 && r <= 0x08FF
}

// allowedKasratanWords are the exact Arabic defective nouns whose final kasratan (U+064D) is
// allowed by the Arabic mark rule (#1106 decision 7).
var allowedKasratanWords = []string{"جارٍ", "ثوانٍ"}

// strayVowelMark answers the first mark on an Arabic letter in s, with what stands around it, that
// is not the tanween fathatan (U+064B) on the letter before its alef (مرحبًا, never مرحباً) or the
// final kasratan (U+064D) of the exact words جارٍ and ثوانٍ: no other mark is written (#667
// decision 10, #1106 decision 7).
func strayVowelMark(s string) string {
	runes := []rune(s)
	isWordPart := func(r rune) bool { return isArabicLetter(r) || isArabicMark(r) || r == 'ـ' }
	for i, r := range runes {
		if !isArabicMark(r) {
			continue
		}
		if r == 0x064B && i > 0 && isArabicLetter(runes[i-1]) && runes[i-1] != 'ا' && i+1 < len(runes) && runes[i+1] == 'ا' {
			continue
		}
		if r == 0x064D && (i+1 == len(runes) || !isWordPart(runes[i+1])) {
			start := i
			for start > 0 && isWordPart(runes[start-1]) {
				start--
			}
			if slices.Contains(allowedKasratanWords, string(runes[start:i+1])) {
				continue
			}
		}
		return string(runes[max(0, i-3):min(len(runes), i+2)])
	}
	return ""
}

func TestStrayVowelMark(t *testing.T) {
	for _, v := range []string{"مرحباً", "مُرحبا", "معطّل", "مكوَّن", "إلْغاء", "شكرًً", "ًا", "كتابٍ", "ثانٍ", "ماضٍ", "الجارٍ", "ثوانٍا", "جارٍٍ", "جَارٍ", "ٍ"} {
		assert.NotEmptyf(t, strayVowelMark(v), "%q breaks the rule", v)
	}
	for _, v := range []string{"مرحبًا", "حرفًا", "تلقائيًا", "مفعلًا", "سريًا", "معطل", "مكون", "Sign in", "11 يومًا", "جارٍ", "جارٍ الرفع…", "قبل\u00a03\u00a0ثوانٍ"} {
		assert.Emptyf(t, strayVowelMark(v), "%q keeps the rule", v)
	}
}

// signature is how a body in lang signs off: a closing phrase with the app name on the next line, or
// in Japanese and Simplified Chinese, which close with no phrase (#662 decision 3, #663 decision 5),
// the app name alone in its paragraph. In Arabic, read right to left, the app name is set apart in a
// span of its own direction (#936 decision 5).
// writtenLink is the link to the reset page as an email in lang writes it out, to copy: drawn as a
// link to itself, and in Arabic, read right to left, set apart left to right around its <a>.
func writtenLink(lang string) string {
	if lang == "ar" {
		return `<span dir="ltr">` + linkTo(escapedLink, escapedLink) + `</span>`
	}
	return linkTo(escapedLink, escapedLink)
}

func signature(lang string) string {
	switch lang {
	case "ja", "zh-Hans":
		return "</p>\n<p>Acme Portal</p>"
	case "ar":
		return "<br>\n<span dir=\"ltr\">Acme Portal</span></p>"
	}
	return "<br>\nAcme Portal</p>"
}

// Every Japanese email that offers {{name}} opens with "{{name}} 様" alone on its line, and the four
// that offer none open with their text; each that closes does so with the app name alone, with no
// closing phrase; and each bold sentence is drawn bold, never as asterisks (#662 decision 3).
func TestBuiltIns_JapaneseGreetsByNameAndClosesWithTheAppName(t *testing.T) {
	for _, email := range BuiltIns() {
		t.Run(email.ID, func(t *testing.T) {
			text, ok := email.BuiltIn["ja"]
			require.Truef(t, ok, "%s has Japanese text", email.ID)
			offersName := slices.ContainsFunc(email.Placeholders, func(p Placeholder) bool { return p.Name == Name })
			first, _, _ := strings.Cut(text.Body, "\n")
			if offersName {
				assert.Equal(t, "{{name}} 様", first)
			} else {
				assert.NotContains(t, text.Body, "様", "an email that offers no name greets no one")
			}

			rendered, err := email.Render("ja", text, testValues, testLook)
			require.NoError(t, err)
			body := string(rendered.Body)
			if email.ID != "test" { // which, as in English, does not close
				assert.True(t, strings.HasSuffix(text.Body, "\n\n{{app_name}}"), "closes with the app name alone: %q", text.Body)
				assert.True(t, strings.HasSuffix(body, signature("ja")+"\n"), body)
			}
			assert.NotContains(t, body, "*", "every bold sentence is drawn bold")
			assert.Equal(t, strings.Count(text.Body, "**")/2, strings.Count(body, "<strong>"))
			if offersName {
				assert.True(t, strings.HasPrefix(body, "<p>Ana 様</p>\n"), body)
			}
		})
	}
}

// Every Korean email that offers {{name}} opens with "{{name}} 님, 안녕하세요." alone on its line, 님
// written apart from the name; the activation and existing-account emails, which open "Hello," in
// English, open "안녕하세요.", and the welcome and test emails open with their text. Each that closes
// does so with "감사합니다." on its own line and the app name on the next, in one paragraph; the test
// email does not close. Each bold sentence is drawn bold, never as asterisks (#664 decision 3).
func TestBuiltIns_KoreanGreetsByNameAndClosesWithThanks(t *testing.T) {
	for _, email := range BuiltIns() {
		t.Run(email.ID, func(t *testing.T) {
			text, ok := email.BuiltIn["ko"]
			require.Truef(t, ok, "%s has Korean text", email.ID)
			offersName := slices.ContainsFunc(email.Placeholders, func(p Placeholder) bool { return p.Name == Name })
			first, _, _ := strings.Cut(text.Body, "\n")
			switch {
			case offersName:
				assert.Equal(t, "{{name}} 님, 안녕하세요.", first)
			case email.ID == "activation_link" || email.ID == "registration_existing_account":
				assert.Equal(t, "안녕하세요.", first)
			default:
				assert.NotContains(t, text.Body, "안녕하세요", "the welcome and test emails open with their text")
			}

			rendered, err := email.Render("ko", text, testValues, testLook)
			require.NoError(t, err)
			body := string(rendered.Body)
			if email.ID == "test" { // which, as in English, does not close
				assert.NotContains(t, text.Body, "감사합니다.")
			} else {
				assert.True(t, strings.HasSuffix(text.Body, "\n\n감사합니다.\n{{app_name}}"), "closes with thanks above the app name: %q", text.Body)
				assert.True(t, strings.HasSuffix(body, "<p>감사합니다."+signature("ko")+"\n"), body)
			}
			assert.NotContains(t, body, "*", "every bold sentence is drawn bold")
			assert.Equal(t, strings.Count(text.Body, "**")/2, strings.Count(body, "<strong>"))
			if offersName {
				assert.True(t, strings.HasPrefix(body, "<p>Ana 님, 안녕하세요.</p>\n"), body)
			}
		})
	}
}

// Every Hindi email that offers {{name}} opens with "नमस्ते {{name}}," alone on its line, with no जी
// after the name; the activation and existing-account emails, which open "Hello," in English, open
// "नमस्ते,", and the welcome and test emails open with their text. Each that closes does so with
// "धन्यवाद," on its own line and the app name on the next, in one paragraph; the test email does not
// close. Each bold sentence is drawn bold, never as asterisks (#670 decision 6).
func TestBuiltIns_HindiGreetsByNameAndClosesWithThanks(t *testing.T) {
	for _, email := range BuiltIns() {
		t.Run(email.ID, func(t *testing.T) {
			text, ok := email.BuiltIn["hi"]
			require.Truef(t, ok, "%s has Hindi text", email.ID)
			offersName := slices.ContainsFunc(email.Placeholders, func(p Placeholder) bool { return p.Name == Name })
			first, _, _ := strings.Cut(text.Body, "\n")
			switch {
			case offersName:
				assert.Equal(t, "नमस्ते {{name}},", first)
			case email.ID == "activation_link" || email.ID == "registration_existing_account":
				assert.Equal(t, "नमस्ते,", first)
			default:
				assert.NotContains(t, text.Body, "नमस्ते", "the welcome and test emails open with their text")
			}
			assert.NotContains(t, text.Body, "जी", "no जी follows the name")

			rendered, err := email.Render("hi", text, testValues, testLook)
			require.NoError(t, err)
			body := string(rendered.Body)
			if email.ID == "test" { // which, as in English, does not close
				assert.NotContains(t, text.Body, "धन्यवाद")
			} else {
				assert.True(t, strings.HasSuffix(text.Body, "\n\nधन्यवाद,\n{{app_name}}"), "closes with thanks above the app name: %q", text.Body)
				assert.True(t, strings.HasSuffix(body, "<p>धन्यवाद,"+signature("hi")+"\n"), body)
			}
			assert.NotContains(t, body, "*", "every bold sentence is drawn bold")
			assert.Equal(t, strings.Count(text.Body, "**")/2, strings.Count(body, "<strong>"))
			if offersName {
				assert.True(t, strings.HasPrefix(body, "<p>नमस्ते Ana,</p>\n"), body)
			}
		})
	}
}

// Every Arabic email that offers {{name}} opens "مرحبًا {{name}}،" alone in its first paragraph, the
// name set apart in a span of its direction and the Arabic comma after it, and the two that open
// "Hello," in English open "مرحبًا،"; the welcome and test emails open with their text. Every email
// but the test email closes "مع أطيب التحيات،" on its own line with the app name on the next, in
// one paragraph, and each bold sentence is drawn bold, never as asterisks (#667 decision 4).
func TestBuiltIns_ArabicGreetsByNameAndClosesWithBestRegards(t *testing.T) {
	leila := testValues
	leila.Name = "ليلى حداد"
	for _, email := range BuiltIns() {
		t.Run(email.ID, func(t *testing.T) {
			text, ok := email.BuiltIn["ar"]
			require.Truef(t, ok, "%s has Arabic text", email.ID)
			offersName := slices.ContainsFunc(email.Placeholders, func(p Placeholder) bool { return p.Name == Name })
			first, _, _ := strings.Cut(text.Body, "\n")
			switch {
			case offersName:
				assert.Equal(t, "مرحبًا {{name}}،", first)
			case email.ID == "activation_link" || email.ID == "registration_existing_account":
				assert.Equal(t, "مرحبًا،", first)
			default:
				assert.NotContains(t, first, "مرحبًا", "the welcome and test emails open with their text")
			}

			rendered, err := email.Render("ar", text, leila, testLook)
			require.NoError(t, err)
			body := string(rendered.Body)
			if email.ID == "test" { // which, as in English, does not close
				assert.NotContains(t, text.Body, "مع أطيب التحيات")
			} else {
				assert.True(t, strings.HasSuffix(text.Body, "\n\nمع أطيب التحيات،\n{{app_name}}"), "closes above the app name: %q", text.Body)
				assert.True(t, strings.HasSuffix(body, "<p>مع أطيب التحيات،<br>\n<span dir=\"ltr\">Acme Portal</span></p>\n"), body)
			}
			assert.NotContains(t, body, "*", "every bold sentence is drawn bold")
			assert.Equal(t, strings.Count(text.Body, "**")/2, strings.Count(body, "<strong>"))
			if offersName {
				assert.True(t, strings.HasPrefix(body, "<p>مرحبًا <span dir=\"rtl\">ليلى حداد</span>،</p>\n"), body)
			}
		})
	}
}
