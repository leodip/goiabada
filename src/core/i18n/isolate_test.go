package i18n_test

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// The isolate characters, written out by code point rather than taken from the package, so a test
// cannot pass by sharing a wrong constant with the code (#936 decision 2).
const (
	lri = "\u2066" // LEFT-TO-RIGHT ISOLATE
	fsi = "\u2068" // FIRST STRONG ISOLATE
	pdi = "\u2069" // POP DIRECTIONAL ISOLATE
)

// inArabic is a request asking for Arabic through ui_locales, read right to left.
func inArabic() context.Context {
	return i18n.WithLocale(context.Background(), true, "ar")
}

// In a right-to-left catalog, T isolates each string value it substitutes: a value holding a
// right-to-left letter in a first-strong isolate, so a name in Arabic or Hebrew keeps its own
// direction, and any other, a URI, a phone number or a run of Arabic-Indic digits with no letter,
// in a left-to-right one, so it holds together left to right. An empty string and a number are
// substituted as they are. The catalog is Arabic's, asked for as ui_locales asks for it.
func TestT_RightToLeftCatalogIsolatesEachStringValue(t *testing.T) {
	ctx := inArabic()
	for name, c := range map[string]struct {
		value any
		want  string
	}{
		"an email address":      {"user@example.com", "أرسلنا رمزًا إلى " + lri + "user@example.com" + pdi + ". يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
		"a URI":                 {"https://example.com/callback?x=1", "أرسلنا رمزًا إلى " + lri + "https://example.com/callback?x=1" + pdi + ". يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
		"a phone number":        {"+1 555 0100", "أرسلنا رمزًا إلى " + lri + "+1 555 0100" + pdi + ". يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
		"Arabic-Indic digits":   {"٠١٢٣", "أرسلنا رمزًا إلى " + lri + "٠١٢٣" + pdi + ". يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
		"an Arabic name":        {"ليلى", "أرسلنا رمزًا إلى " + fsi + "ليلى" + pdi + ". يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
		"a Hebrew name":         {"דנה", "أرسلنا رمزًا إلى " + fsi + "דנה" + pdi + ". يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
		"a Latin and an Arabic": {"Ana ليلى", "أرسلنا رمزًا إلى " + fsi + "Ana ليلى" + pdi + ". يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
		"an empty string":       {"", "أرسلنا رمزًا إلى . يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
		"a number":              {42, "أرسلنا رمزًا إلى 42. يرجى التحقق من صندوق الوارد ومجلد الرسائل غير المرغوب فيها."},
	} {
		t.Run(name, func(t *testing.T) {
			got := i18n.T(ctx, "adminconsole.account.email_verification.code_sent", map[string]any{"email": c.value})
			assert.Equal(t, c.want, got)
		})
	}
}

// Every value of a sentence is isolated on its own, each with its own kind of isolate.
func TestT_RightToLeftCatalogIsolatesEveryValueOfASentence(t *testing.T) {
	got := i18n.T(inArabic(), "consent.scope.permission_template", map[string]any{"permission": "read:all", "resource": "مخزن"})
	assert.Equal(t, "الإذن "+lri+"read:all"+pdi+" على المورد "+fsi+"مخزن"+pdi, got)
}

// A counted phrase isolates its other values and leaves its count, a number, as it is.
func TestTCount_RightToLeftCatalogIsolatesTheValuesButNotTheCount(t *testing.T) {
	ctx := inArabic()
	assert.Equal(t, "قبل\u00a03\u00a0ثوان", i18n.TCount(ctx, "common.since.second", 3))
	got := i18n.TCount(ctx, "adminconsole.admin_branding.delete.clients", 2, map[string]any{"defaultBrand": "Acme"})
	assert.Equal(t, "عدد الـ client التي تستخدمها: 2. سينتقل كل منها إلى العلامة التجارية الافتراضية "+lri+"Acme"+pdi+".", got)
	assert.NotContains(t, got, lri+"2")
}

// A refusal localized from a right-to-left catalog carries the invisible characters too, its number
// left as it is, while its English fallback, which protocol surfaces answer, carries none.
func TestLocalizedError_RightToLeftCatalogIsolatesItsValues(t *testing.T) {
	err := i18n.NewLocalizedError("handler.brand.footer_link_language_invalid", map[string]any{"link": 2, "language": "xx"})
	assert.Equal(t, "للرابط 2 تسمية بلغة "+lri+"xx"+pdi+"، وهي ليست لغة مضمنة.", err.Localize(inArabic()))
	assert.Equal(t, "Link 2 has a label for xx, which is not a built-in language.", err.EnglishFallback())
}

// In a left-to-right catalog T substitutes values exactly as given, with no isolate character.
func TestT_LeftToRightCatalogSubstitutesValuesAsGiven(t *testing.T) {
	for _, tag := range []string{"en", "pt-BR"} {
		ctx := i18n.WithPageLanguage(context.Background(), tag)
		got := i18n.T(ctx, "consent.scope.permission_template", map[string]any{"permission": "read:all", "resource": "مخزن"})
		assert.NotContains(t, got, lri, tag)
		assert.NotContains(t, got, fsi, tag)
		assert.NotContains(t, got, pdi, tag)
		assert.Contains(t, got, "read:all", tag)
		assert.Contains(t, got, "مخزن", tag)
	}
}

// Isolate applies T's rule to one value, for a template's title or attribute, where a <bdi> cannot
// go: in a right-to-left catalog it isolates the value by its letters, and in a left-to-right one it
// answers the value unchanged, as it does an empty string in either.
func TestIsolate_IsTsRuleForOneValue(t *testing.T) {
	rtl := inArabic()
	assert.Equal(t, lri+"https://example.com"+pdi, i18n.Isolate(rtl, "https://example.com"))
	assert.Equal(t, lri+"+1 555 0100"+pdi, i18n.Isolate(rtl, "+1 555 0100"))
	assert.Equal(t, fsi+"ليلى"+pdi, i18n.Isolate(rtl, "ليلى"))
	assert.Empty(t, i18n.Isolate(rtl, ""))

	for _, ctx := range []context.Context{context.Background(), i18n.WithPageLanguage(context.Background(), "de")} {
		assert.Equal(t, "https://example.com", i18n.Isolate(ctx, "https://example.com"))
		assert.Equal(t, "ليلى", i18n.Isolate(ctx, "ليلى"))
	}
}

// ValueDirection is the direction T's rule reads a value in, the dir of the span a right-to-left
// email sets a value apart in, and IsolateValue the isolate it wraps it in whatever the catalog, for
// text that knows its own direction: an email's subject and plain-text part (#936 decision 5).
func TestValueDirectionAndIsolateValue_AreTsRuleWhateverTheCatalog(t *testing.T) {
	for _, c := range []struct {
		value, dir, isolated string
	}{
		{"user@example.com", "ltr", lri + "user@example.com" + pdi},
		{"+1 555 0100", "ltr", lri + "+1 555 0100" + pdi},
		{"٠١٢٣", "ltr", lri + "٠١٢٣" + pdi},
		{"ليلى", "rtl", fsi + "ليلى" + pdi},
		{"Ana דנה", "rtl", fsi + "Ana דנה" + pdi},
		{"", "ltr", ""},
	} {
		t.Run(c.value, func(t *testing.T) {
			assert.Equal(t, c.dir, i18n.ValueDirection(c.value))
			assert.Equal(t, c.isolated, i18n.IsolateValue(c.value))
		})
	}
}
