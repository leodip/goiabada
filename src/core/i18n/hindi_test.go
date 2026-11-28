package i18n

import (
	"context"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A request asking for Hindi, through ui_locales or the browser's Accept-Language, reads the pages
// and the refusals in Hindi, each sentence ending in the danda. So do Chrome's Hindi list, Marathi
// or Indian English listed before Hindi, and a language Goiabada does not ship listed before it
// (#670 decision 3).
func TestHindi_RequestPreferencesAndRefusals(t *testing.T) {
	for _, tc := range []struct{ target, accept string }{
		{"/auth/pwd?ui_locales=hi", "en"},
		{"/auth/pwd?ui_locales=hi-IN", "en"},
		{"/auth/pwd", "hi-IN"},
		{"/auth/pwd", "hi-IN,hi;q=0.9,en-US;q=0.8,en;q=0.7"},
		{"/auth/pwd", "mr,hi;q=0.9"},
		{"/auth/pwd", "en-IN,hi;q=0.9"},
		{"/auth/pwd", "sv-SE,hi;q=0.9"},
	} {
		t.Run(tc.target+tc.accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", tc.target, nil)
			req.Header.Set("Accept-Language", tc.accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, "hi", CatalogTag(ctx))
			assert.Equal(t, "लॉग इन", T(ctx, "auth.pwd.title"))
			assert.Equal(t, "लॉग इन करें", T(ctx, "auth.pwd.button"))
			assert.Equal(t, "पासवर्ड याद नहीं है?", T(ctx, "auth.pwd.forgot_password"))
			assert.Equal(t, "ऑथेंटिकेशन विफल रहा।", NewLocalizedError(ErrCodeLoginAuthFailed, nil).Localize(ctx))
			assert.Equal(t, "ईमेल पते मेल नहीं खाते।", T(ctx, "adminconsole.refusal.account_email.confirmation_mismatch"))
			assert.Equal(t, "पासवर्ड में कम से कम 15 वर्ण रखें।", T(ctx, "validator.password.too_short", map[string]any{"min": 15}))
		})
	}
}

// A request listing Japanese before Hindi reads Japanese: Hindi is the second choice, not a
// stand-in for the first.
func TestHindi_JapaneseListedFirstReadsJapanese(t *testing.T) {
	for _, accept := range []string{"ja,hi", "ja-JP,hi-IN;q=0.9"} {
		t.Run(accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/auth/pwd", nil)
			req.Header.Set("Accept-Language", accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, "ja", CatalogTag(ctx))
			assert.Equal(t, "ログイン", T(ctx, "auth.pwd.title"))
		})
	}
}

// Indian English listed before Hindi reads English, and so does Hindi written in Latin script: the
// Hindi catalog is in Devanagari.
func TestHindi_EnglishFirstAndHindiInLatinScriptReadEnglish(t *testing.T) {
	for _, accept := range []string{"en-IN,en;q=0.9,hi;q=0.8", "hi-Latn"} {
		t.Run(accept, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/auth/pwd", nil)
			req.Header.Set("Accept-Language", accept)
			ctx := throughLocaleMiddleware(t, req).Context()
			assert.Equal(t, "en", CatalogTag(ctx))
			assert.Equal(t, "Sign in", T(ctx, "auth.pwd.title"))
		})
	}
}

// Every Hindi tag reads the one Hindi catalog, and keeps its own tag for choosing an email's text.
func TestHindi_RegionalTagsUseTheBuiltInCatalog(t *testing.T) {
	for _, locale := range []string{"hi", "hi-IN"} {
		t.Run(locale, func(t *testing.T) {
			ctx := WithLocale(context.Background(), true, locale, "en")
			assert.Equal(t, "hi", CatalogTag(ctx))
			assert.Equal(t, locale, LocaleTag(ctx), "email copy selection retains the recipient’s regional tag")
			assert.Equal(t, "पासवर्ड", T(ctx, "auth.pwd.password_label"))
		})
	}
}

// A known user whose page language is hi reads Hindi over a request asking for German and Italian.
func TestHindi_ThePageLanguageWinsOverTheRequest(t *testing.T) {
	ctx := WithPageLanguage(throughLocale(t, nil, "/forgot-password?ui_locales=de", "it"), "hi")
	assert.Equal(t, "hi", CatalogTag(ctx))
	assert.Equal(t, "अपना पासवर्ड रीसेट करें", T(ctx, "forgot_password.title"))
}

// A recipient on Automatic whose Language and region is hi or hi-IN gets Hindi, whatever the
// sender's request read, and one who chose hi gets it over their Language and region.
func TestHindi_TheRecipientReadsHindi(t *testing.T) {
	for _, tc := range []struct{ name, pageLanguage, locale string }{
		{"Automatic, hi", "", "hi"},
		{"Automatic, hi-IN", "", "hi-IN"},
		{"hi chosen over French", "hi", "fr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sender := throughLocale(t, nil, "/forgot-password?ui_locales=de", "it")
			require.Equal(t, "Passwort zurücksetzen", T(sender, "forgot_password.title"))

			ctx := WithRecipientLanguage(sender, tc.pageLanguage, tc.locale)
			assert.Equal(t, "hi", CatalogTag(ctx))
			assert.Equal(t, "अपना पासवर्ड रीसेट करें", T(ctx, "forgot_password.title"))
		})
	}
}

// The user details page, a client's deletion and the clients list keep client and token in Latin
// script, uninflected and the same for one and for several, each postposition a word of its own
// ("client को") (#670 decisions 1 and 5).
func TestHindi_KeptEnglishTermsTakeTheirPostpositionApart(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "hi-IN", "en")
	assert.Equal(t, "बंद उपयोगकर्ता लॉग इन नहीं कर सकता, और client उसके token रिन्यू नहीं कर सकते।", T(ctx, "adminconsole.admin_users.details.field.enabled_hint"))
	assert.Equal(t, "इस client को मिटाने से इससे जुड़ी हर चीज़ भी मिट जाएगी, जिसमें उपयोगकर्ताओं की इसे दी गई सहमतियां और इसे दी गई अनुमतियां शामिल हैं। इससे लॉग इन करने वाली हर चीज़ काम करना बंद कर देगी।", T(ctx, "adminconsole.admin_clients.delete.lead"))
	assert.Equal(t, "अभी कोई client नहीं है।", T(ctx, "adminconsole.admin_clients.list.empty"))
	assert.Equal(t, "नया client", T(ctx, "adminconsole.admin_clients.list.create_button"))
}

// A Hindi counted phrase has two forms, and one covers 0 and 1: the brand list's warning reads
// जोड़ी at 0 and 1 and जोड़ियां at 2 and 11, each with its number written; a brand's clients, a kept
// English term, change only their verb (#670 decision 5).
func TestHindi_CountedPhrasesReadTheOneFormAtZeroAndOne(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "hi-IN", "en")
	for _, tc := range []struct {
		count            int
		warnings, client string
	}{
		{0, "0 जोड़ी न्यूनतम कंट्रास्ट से कम", "0 client इस ब्रांड का उपयोग करता है।"},
		{1, "1 जोड़ी न्यूनतम कंट्रास्ट से कम", "1 client इस ब्रांड का उपयोग करता है।"},
		{2, "2 जोड़ियां न्यूनतम कंट्रास्ट से कम", "2 client इस ब्रांड का उपयोग करते हैं।"},
		{11, "11 जोड़ियां न्यूनतम कंट्रास्ट से कम", "11 client इस ब्रांड का उपयोग करते हैं।"},
	} {
		t.Run(strconv.Itoa(tc.count), func(t *testing.T) {
			assert.Equal(t, tc.warnings, TCount(ctx, "adminconsole.admin_branding.list.warnings", tc.count))
			assert.Equal(t, tc.client, TCount(ctx, "adminconsole.admin_branding.brand.clients", tc.count))
		})
	}
}

// The brand editor's refusals name the choices as its form draws them: the background image's
// refusal says समाएं, the contain option's label, not a transliteration of "contain", and the
// corners' refusal names the three corner labels.
func TestHindi_BrandRefusalsNameTheDisplayedChoices(t *testing.T) {
	ctx := WithLocale(context.Background(), true, "hi-IN", "en")
	for _, tc := range []struct {
		code, refusal string
		labelKeys     []string
		labels        []string
	}{
		{
			ErrCodeBrandBackgroundFitInvalid, "बैकग्राउंड इमेज के लिए कवर, समाएं या टाइल चुनें।",
			[]string{"adminconsole.admin_branding.background_fit.cover", "adminconsole.admin_branding.background_fit.contain", "adminconsole.admin_branding.background_fit.tile"},
			[]string{"कवर", "समाएं", "टाइल"},
		},
		{
			ErrCodeBrandCornersInvalid, "चौकोर, गोल या पिल कोने चुनें।",
			[]string{"adminconsole.admin_branding.corners.square", "adminconsole.admin_branding.corners.rounded", "adminconsole.admin_branding.corners.pill"},
			[]string{"चौकोर", "गोल", "पिल"},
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
