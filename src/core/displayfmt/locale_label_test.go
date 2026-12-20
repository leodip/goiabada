package displayfmt

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLocaleLabel(t *testing.T) {
	// Base language + explicit region: native name gains the region endonym,
	// English name kept in parentheses.
	assert.Equal(t, "português (Brasil) (Portuguese (Brazil))", LocaleLabel("pt-BR", "Portuguese (Brazil)"))
	assert.Equal(t, "العربية (مصر) (Arabic (Egypt))", LocaleLabel("ar-EG", "Arabic (Egypt)"))
	assert.Equal(t, "Afrikaans (Suid-Afrika) (Afrikaans (South Africa))", LocaleLabel("af-ZA", "Afrikaans (South Africa)"))
	assert.Equal(t, "हिन्दी (भारत) (Hindi (India))", LocaleLabel("hi-IN", "Hindi (India)"))
	assert.Equal(t, "Kiswahili (Kenya) (Swahili (Kenya))", LocaleLabel("sw-KE", "Swahili (Kenya)"))

	// Explicit override: sw-CD replaces CLDR 32's "Kingwana" with CLDR 49 Swahili's
	// language and DR Congo territory name.
	assert.Equal(t, "Kiswahili (Kongo - Kinshasa) (Swahili (Congo - Kinshasa))", LocaleLabel("sw-CD", "Swahili (Congo - Kinshasa)"))

	// Specialized endonyms are used verbatim (region or script already folded in).
	assert.Equal(t, "American English (English (United States))", LocaleLabel("en-US", "English (United States)"))
	assert.Equal(t, "português europeu (Portuguese (Portugal))", LocaleLabel("pt-PT", "Portuguese (Portugal)"))
	assert.Equal(t, "español latinoamericano (Spanish (Latin America))", LocaleLabel("es-419", "Spanish (Latin America)"))
	assert.Equal(t, "简体中文 (Chinese (Simplified))", LocaleLabel("zh-Hans", "Chinese (Simplified)"))

	// Bare language (no explicit region): native name only, no invented region.
	assert.Equal(t, "português (Portuguese)", LocaleLabel("pt", "Portuguese"))
	assert.Equal(t, "日本語 (Japanese)", LocaleLabel("ja", "Japanese"))
	assert.Equal(t, "한국어 (Korean)", LocaleLabel("ko", "Korean"))
	assert.Equal(t, "हिन्दी (Hindi)", LocaleLabel("hi", "Hindi"))
	assert.Equal(t, "العربية (Arabic)", LocaleLabel("ar", "Arabic"))
	assert.Equal(t, "Kiswahili (Swahili)", LocaleLabel("sw", "Swahili"))

	// Native == English: no redundant "English (English)".
	assert.Equal(t, "English", LocaleLabel("en", "English"))

	// Unparseable id: fall back to the English name alone.
	assert.Equal(t, "Klingon", LocaleLabel("not-a-locale", "Klingon"))
}

// The native half of a label is the language's own name, and nothing when the label is the English
// name alone: the endonym equals it, or CLDR has none.
func TestLocaleOwnName(t *testing.T) {
	assert.Equal(t, "Deutsch", LocaleOwnName("de", "German"))
	assert.Equal(t, "العربية", LocaleOwnName("ar", "Arabic"))
	assert.Equal(t, "Kiswahili", LocaleOwnName("sw", "Swahili"))
	assert.Equal(t, "Kiswahili (Kongo - Kinshasa)", LocaleOwnName("sw-CD", "Swahili (Congo - Kinshasa)"))
	assert.Equal(t, "português (Brasil)", LocaleOwnName("pt-BR", "Portuguese (Brazil)"))
	assert.Empty(t, LocaleOwnName("en", "English"))
	assert.Empty(t, LocaleOwnName("not-a-locale", "Klingon"))

	// Compare the unmodified CLDR display result (including region handling) against the sw-CD
	// exception so a golang.org/x/text update that produces the same label retires the exception.
	assert.NotEqual(t, "Kiswahili (Kongo - Kinshasa)", cldrNativeLocaleName("sw-CD"),
		"CLDR display data now formats sw-CD as Kiswahili (Kongo - Kinshasa); delete the sw-CD exception in nativeLocaleName")
}
