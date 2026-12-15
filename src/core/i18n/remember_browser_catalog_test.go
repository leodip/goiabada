package i18n

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
)

const (
	expectedRememberBrowserHintEN   = "Don't use this on shared browsers. A cookie may let you skip the code even after you sign out."
	expectedRememberBrowserHintPtBR = "Não use em navegadores compartilhados. Um cookie pode pular o código mesmo após sair."
)

// The two-factor "Remember this browser" hint is translated in every built-in catalog and names
// the cookie in each locale's own Stay signed in vocabulary (#1210).
func TestCatalog_RememberBrowserHintIsTranslatedEverywhere(t *testing.T) {
	const key = "auth.otp.remember_browser_hint"

	en := loadCatalogFlat(t, "active.en.toml")
	assert.Equalf(t, expectedRememberBrowserHintEN, en[key], "active.en.toml: %q", key)

	ptBR := loadCatalogFlat(t, "active.pt-BR.toml")
	assert.Equalf(t, expectedRememberBrowserHintPtBR, ptBR[key], "active.pt-BR.toml: %q", key)

	// Independent cookie-term expectations matching each locale's auth.keep_signed_in.note
	// vocabulary while allowing normal inflection and capitalization.
	cookieTerms := map[string]*regexp.Regexp{
		"active.en.toml":      regexp.MustCompile(`(?i)\bcookies?\b`),
		"active.ar.toml":      regexp.MustCompile(`ملف(?:ات)? تعريف (?:ال)?ارتباط`),
		"active.de.toml":      regexp.MustCompile(`(?i)\bcookies?\b`),
		"active.es.toml":      regexp.MustCompile(`(?i)\bcookies?\b`),
		"active.fr.toml":      regexp.MustCompile(`(?i)\bcookies?\b`),
		"active.hi.toml":      regexp.MustCompile(`कुकी`),
		"active.id.toml":      regexp.MustCompile(`(?i)\bcookies?\b`),
		"active.it.toml":      regexp.MustCompile(`(?i)\bcookies?\b`),
		"active.ja.toml":      regexp.MustCompile(`(?i)\bcookies?\b`),
		"active.ko.toml":      regexp.MustCompile(`쿠키`),
		"active.pl.toml":      regexp.MustCompile(`(?i)\bplik\p{L}*\s+cookie\b`),
		"active.pt-BR.toml":   regexp.MustCompile(`(?i)\bcookies?\b`),
		"active.ru.toml":      regexp.MustCompile(`(?i)файл\p{Cyrillic}*\s+cookie\b`),
		"active.sw.toml":      regexp.MustCompile(`(?i)\b[kv]idakuzi\b`),
		"active.zh-Hans.toml": regexp.MustCompile(`(?i)\bcookies?\b`),
	}

	gotCatalogs := make([]string, 0, len(cookieTerms))
	for name := range cookieTerms {
		gotCatalogs = append(gotCatalogs, name)
	}
	assert.ElementsMatch(t, catalogNames(t), gotCatalogs, "every built-in catalog has an expected cookie term")

	for _, name := range catalogNames(t) {
		catalog := loadCatalogFlat(t, name)
		value := catalog[key]
		assert.NotEmptyf(t, value, "%s: %q", name, key)
		if name != "active.en.toml" {
			assert.NotEqualf(t, en[key], value, "%s: %q is still the English", name, key)
		}
		if pattern, ok := cookieTerms[name]; ok {
			assert.Regexpf(t, pattern, value, "%s: %q must name the cookie in the locale's vocabulary", name, key)
		}
	}
}
