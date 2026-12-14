package render

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLocaleLabel(t *testing.T) {
	// Base language + explicit region: native name gains the region endonym,
	// English name kept in parentheses.
	assert.Equal(t, "português (Brasil) (Portuguese (Brazil))", localeLabel("pt-BR", "Portuguese (Brazil)"))
	assert.Equal(t, "العربية (مصر) (Arabic (Egypt))", localeLabel("ar-EG", "Arabic (Egypt)"))
	assert.Equal(t, "Afrikaans (Suid-Afrika) (Afrikaans (South Africa))", localeLabel("af-ZA", "Afrikaans (South Africa)"))
	assert.Equal(t, "हिन्दी (भारत) (Hindi (India))", localeLabel("hi-IN", "Hindi (India)"))
	assert.Equal(t, "Kiswahili (Kenya) (Swahili (Kenya))", localeLabel("sw-KE", "Swahili (Kenya)"))

	// Explicit override: sw-CD replaces CLDR 32's "Kingwana" with CLDR 49 Swahili's
	// language and DR Congo territory name.
	assert.Equal(t, "Kiswahili (Kongo - Kinshasa) (Swahili (Congo - Kinshasa))", localeLabel("sw-CD", "Swahili (Congo - Kinshasa)"))

	// Specialized endonyms are used verbatim (region or script already folded in).
	assert.Equal(t, "American English (English (United States))", localeLabel("en-US", "English (United States)"))
	assert.Equal(t, "português europeu (Portuguese (Portugal))", localeLabel("pt-PT", "Portuguese (Portugal)"))
	assert.Equal(t, "español latinoamericano (Spanish (Latin America))", localeLabel("es-419", "Spanish (Latin America)"))
	assert.Equal(t, "简体中文 (Chinese (Simplified))", localeLabel("zh-Hans", "Chinese (Simplified)"))

	// Bare language (no explicit region): native name only, no invented region.
	assert.Equal(t, "português (Portuguese)", localeLabel("pt", "Portuguese"))
	assert.Equal(t, "日本語 (Japanese)", localeLabel("ja", "Japanese"))
	assert.Equal(t, "한국어 (Korean)", localeLabel("ko", "Korean"))
	assert.Equal(t, "हिन्दी (Hindi)", localeLabel("hi", "Hindi"))
	assert.Equal(t, "العربية (Arabic)", localeLabel("ar", "Arabic"))
	assert.Equal(t, "Kiswahili (Swahili)", localeLabel("sw", "Swahili"))

	// Native == English: no redundant "English (English)".
	assert.Equal(t, "English", localeLabel("en", "English"))

	// Unparseable id: fall back to the English name alone.
	assert.Equal(t, "Klingon", localeLabel("not-a-locale", "Klingon"))
}

// The native half of a label is the language's own name, and nothing when the label is the English
// name alone: the endonym equals it, or CLDR has none.
func TestLocaleOwnName(t *testing.T) {
	assert.Equal(t, "Deutsch", localeOwnName("de", "German"))
	assert.Equal(t, "العربية", localeOwnName("ar", "Arabic"))
	assert.Equal(t, "Kiswahili", localeOwnName("sw", "Swahili"))
	assert.Equal(t, "Kiswahili (Kongo - Kinshasa)", localeOwnName("sw-CD", "Swahili (Congo - Kinshasa)"))
	assert.Equal(t, "português (Brasil)", localeOwnName("pt-BR", "Portuguese (Brazil)"))
	assert.Empty(t, localeOwnName("en", "English"))
	assert.Empty(t, localeOwnName("not-a-locale", "Klingon"))

	// Compare the unmodified CLDR display result (including region handling) against the sw-CD
	// exception so a golang.org/x/text update that produces the same label retires the exception.
	assert.NotEqual(t, "Kiswahili (Kongo - Kinshasa)", cldrNativeLocaleName("sw-CD"),
		"CLDR display data now formats sw-CD as Kiswahili (Kongo - Kinshasa); delete the sw-CD exception in nativeLocaleName")
}
