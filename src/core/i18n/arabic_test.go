package i18n

import (
	"context"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// arabicNoBreak writes s with each space a no-break space, as the Arabic catalog writes a relative
// time, so "قبل 3 دقائق" never breaks between قبل and its count.
func arabicNoBreak(s string) string { return strings.ReplaceAll(s, " ", " ") }

// A request asking for Arabic, through ui_locales or the browser's Accept-Language, reads the pages
// and the refusals in Arabic, each question ending in the Arabic question mark. So do Chrome's
// Arabic lists, Persian, Emirati English or a language Goiabada does not ship listed before Arabic
// (#667).
func TestArabic_RequestPreferencesAndRefusals(t *testing.T) {
	for _, tc := range []struct{ target, accept string }{
		{"/auth/pwd?ui_locales=ar", "en"},
		{"/auth/pwd?ui_locales=ar-EG", "en"},
		{"/auth/pwd", "ar-EG"},
		{"/auth/pwd", "ar-SA,ar;q=0.9,en;q=0.8"},
		{"/auth/pwd", "ar-EG,ar;q=0.9,en-US;q=0.8,en;q=0.7"},
		{"/auth/pwd", "fa,ar;q=0.9"},
		{"/auth/pwd", "en-AE,ar;q=0.9"},
		{"/auth/pwd", "sv-SE,ar;q=0.9"},
	} {
		t.Run(tc.target+tc.accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.target, nil)
			req.Header.Set("Accept-Language", tc.accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, "ar", CatalogTag(ctx))
			assert.Equal(t, "rtl", Direction(CatalogTag(ctx)))
			assert.Equal(t, "تسجيل الدخول", T(ctx, "auth.pwd.title"))
			assert.Equal(t, "تسجيل الدخول", T(ctx, "auth.pwd.button"))
			assert.Equal(t, "نسيت كلمة المرور؟", T(ctx, "auth.pwd.forgot_password"))
			assert.Equal(t, "فشلت المصادقة.", NewLocalizedError(ErrCodeLoginAuthFailed, nil).Localize(ctx))
			assert.Equal(t, "عناوين البريد الإلكتروني غير متطابقة.", T(ctx, "adminconsole.refusal.account_email.confirmation_mismatch"))
			assert.Equal(t, "يجب ألا يقل عدد أحرف كلمة المرور عن 15.", T(ctx, "validator.password.too_short", map[string]any{"min": 15}),
				"a number is left as it is, with no isolate")
		})
	}
}

// A request listing Japanese before Arabic reads Japanese, and one listing Moroccan French before
// Arabic reads French: Arabic is the second choice, not a stand-in for the first.
func TestArabic_AnotherLanguageListedFirstReadsThatLanguage(t *testing.T) {
	for _, tc := range []struct{ accept, catalog, title string }{
		{"ja,ar;q=0.9", "ja", "ログイン"},
		{"ja-JP,ar-EG;q=0.9", "ja", "ログイン"},
		{"fr-MA,ar;q=0.9", "fr", "Connexion"},
	} {
		t.Run(tc.accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/auth/pwd", nil)
			req.Header.Set("Accept-Language", tc.accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, tc.catalog, CatalogTag(ctx))
			assert.Equal(t, tc.title, T(ctx, "auth.pwd.title"))
		})
	}
}

// American English listed before Arabic reads English, and so does Arabic written in Latin letters:
// the Arabic catalog is in Arabic script.
func TestArabic_EnglishFirstAndArabicInLatinScriptReadEnglish(t *testing.T) {
	for _, accept := range []string{"en-US,en;q=0.9,ar;q=0.8", "ar-Latn"} {
		t.Run(accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/auth/pwd", nil)
			req.Header.Set("Accept-Language", accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, "en", CatalogTag(ctx))
			assert.Equal(t, "Sign in", T(ctx, "auth.pwd.title"))
		})
	}
}

// Every Arabic tag reads the one Arabic catalog, and keeps its own tag for choosing an email's text.
func TestArabic_RegionalTagsUseTheBuiltInCatalog(t *testing.T) {
	for _, locale := range []string{"ar", "ar-EG", "ar-SA", "ar-MA"} {
		t.Run(locale, func(t *testing.T) {
			ctx := WithLocale(context.Background(), true, locale, "en")
			assert.Equal(t, "ar", CatalogTag(ctx))
			assert.Equal(t, locale, LocaleTag(ctx), "email copy selection retains the recipient’s regional tag")
			assert.Equal(t, "كلمة المرور", T(ctx, "auth.pwd.password_label"))
		})
	}
}

// A known user whose page language is ar reads Arabic over a request asking for German and Italian.
func TestArabic_ThePageLanguageWinsOverTheRequest(t *testing.T) {
	ctx := WithPageLanguage(throughLocale(t, nil, "/forgot-password?ui_locales=de", "it"), "ar")
	assert.Equal(t, "ar", CatalogTag(ctx))
	assert.Equal(t, "إعادة تعيين كلمة المرور", T(ctx, "forgot_password.title"))
}

// A recipient on Automatic whose Language and region is ar or ar-EG gets Arabic, whatever the
// sender's request read, and one who chose ar gets it over their Language and region.
func TestArabic_TheRecipientReadsArabic(t *testing.T) {
	for _, tc := range []struct{ name, pageLanguage, locale string }{
		{"Automatic, ar", "", "ar"},
		{"Automatic, ar-EG", "", "ar-EG"},
		{"ar chosen over French", "ar", "fr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := throughLocale(t, nil, "/forgot-password?ui_locales=de", "it")
			require.Equal(t, "Passwort zurücksetzen", T(sender, "forgot_password.title"))

			ctx := WithRecipientLanguage(sender, tc.pageLanguage, tc.locale)
			assert.Equal(t, "ar", CatalogTag(ctx))
			assert.Equal(t, "إعادة تعيين كلمة المرور", T(ctx, "forgot_password.title"))
		})
	}
}

// The user details page, a client's deletion and the clients list write client in Arabic (العميل,
// عميل) and keep token and Tier 1 terms in Latin script, the article reaching them through a
// tatweel and a space ("الـ token", "الـ scope") (#667 decision 5, #1106).
func TestArabic_ClientsUseArabicWordsAndKeptTermsTakeTatweel(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "ar-EG", "en")
	assert.Equal(t, "لا يمكن للمستخدم المعطل تسجيل الدخول، ولا يمكن لأي عميل تجديد أي token خاص به.", T(ctx, "adminconsole.admin_users.details.field.enabled_hint"))
	assert.Equal(t, "سيؤدي حذف هذا العميل أيضًا إلى حذف كل ما يرتبط به، بما في ذلك الموافقات التي منحها له المستخدمون والأذونات الممنوحة له. سيتوقف عن العمل كل ما يسجل الدخول به.", T(ctx, "adminconsole.admin_clients.delete.lead"))
	assert.Equal(t, "لا يوجد أي عميل بعد.", T(ctx, "adminconsole.admin_clients.list.empty"))
	assert.Equal(t, "عميل جديد", T(ctx, "adminconsole.admin_clients.list.create_button"))
	assert.Contains(t, T(ctx, "adminconsole.admin_clients.tokens.field.idle_timeout_tooltip"), "الـ scope offline_access")
	assert.Contains(t, T(ctx, "adminconsole.admin_clients.tokens.field.idle_timeout_tooltip"), "الـ refresh token")
}

// An Arabic counted phrase has six forms: 0 reads zero, 1 one, 2 two, 3 to 10 few, 11 to 99 many and
// 100 to 102 other, and 103 few again. one and two say their count in words with no digit ("قبل
// دقيقة واحدة", "زوجان", "عميل واحد", "عميلان"), and every other form writes its digit (#667
// decision 7, #1106).
func TestArabic_CountedPhrasesSayOneAndTwoInWords(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "ar-EG", "en")
	for _, tc := range []struct {
		count                              int
		category, since, warnings, clients string
	}{
		{0, "zero", "قبل 0 دقيقة", "0 زوج دون الحد الأدنى للتباين", "يستخدم 0 عميل هذه العلامة التجارية."},
		{1, "one", "قبل دقيقة واحدة", "زوج واحد دون الحد الأدنى للتباين", "يستخدم عميل واحد هذه العلامة التجارية."},
		{2, "two", "قبل دقيقتين", "زوجان دون الحد الأدنى للتباين", "يستخدم عميلان هذه العلامة التجارية."},
		{3, "few", "قبل 3 دقائق", "3 أزواج دون الحد الأدنى للتباين", "يستخدم 3 عملاء هذه العلامة التجارية."},
		{11, "many", "قبل 11 دقيقة", "11 زوجًا دون الحد الأدنى للتباين", "يستخدم 11 عميلًا هذه العلامة التجارية."},
		{100, "other", "قبل 100 دقيقة", "100 زوج دون الحد الأدنى للتباين", "يستخدم 100 عميل هذه العلامة التجارية."},
		{101, "other", "قبل 101 دقيقة", "101 زوج دون الحد الأدنى للتباين", "يستخدم 101 عميل هذه العلامة التجارية."},
		{102, "other", "قبل 102 دقيقة", "102 زوج دون الحد الأدنى للتباين", "يستخدم 102 عميل هذه العلامة التجارية."},
		{103, "few", "قبل 103 دقائق", "103 أزواج دون الحد الأدنى للتباين", "يستخدم 103 عملاء هذه العلامة التجارية."},
	} {
		t.Run(strconv.Itoa(tc.count)+"/"+tc.category, func(t *testing.T) {
			since := TCount(ctx, "common.since.minute", tc.count)
			clients := TCount(ctx, "adminconsole.admin_branding.brand.clients", tc.count)
			assert.Equal(t, arabicNoBreak(tc.since), since)
			assert.Equal(t, tc.warnings, TCount(ctx, "adminconsole.admin_branding.list.warnings", tc.count))
			assert.Equal(t, tc.clients, clients)
			if tc.count == 1 || tc.count == 2 {
				assert.NotContains(t, since, strconv.Itoa(tc.count), "one and two say their count in words")
				assert.NotContains(t, clients, strconv.Itoa(tc.count), "one and two say their count in words")
			}
		})
	}
}

// The brand editor's refusals name the choices as its form draws them, each refusal an instruction
// of يرجى with a verbal noun: the background image's names تغطية, احتواء and تكرار, and the corners'
// the three corner labels (#667 decision 3).
func TestArabic_BrandRefusalsNameTheDisplayedChoices(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "ar-EG", "en")
	for _, tc := range []struct {
		code, refusal string
		labelKeys     []string
		labels        []string
	}{
		{
			ErrCodeBrandBackgroundFitInvalid, "يرجى اختيار تغطية أو احتواء أو تكرار لصورة الخلفية.",
			[]string{"adminconsole.admin_branding.background_fit.cover", "adminconsole.admin_branding.background_fit.contain", "adminconsole.admin_branding.background_fit.tile"},
			[]string{"تغطية", "احتواء", "تكرار"},
		},
		{
			ErrCodeBrandCornersInvalid, "يرجى اختيار زوايا مربعة أو مستديرة أو على شكل كبسولة.",
			[]string{"adminconsole.admin_branding.corners.square", "adminconsole.admin_branding.corners.rounded", "adminconsole.admin_branding.corners.pill"},
			[]string{"مربعة", "مستديرة", "كبسولة"},
		},
	} {
		t.Run(tc.code, func(t *testing.T) {
			refusal := NewLocalizedError(tc.code, nil).Localize(ctx)
			assert.Equal(t, tc.refusal, refusal)
			for i, key := range tc.labelKeys {
				assert.Equal(t, tc.labels[i], T(ctx, key))
				assert.Contains(t, refusal, tc.labels[i])
			}
		})
	}
}
