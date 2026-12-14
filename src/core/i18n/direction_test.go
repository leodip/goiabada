package i18n_test

import (
	"testing"

	"github.com/leodip/goiabada/core/i18n"
	"github.com/stretchr/testify/assert"
)

// A language is read right to left when its script is: Arabic in every region, Hebrew, Persian and
// Urdu, Punjabi as written in Pakistan and Azerbaijani written in Arabic script, against Arabic
// written in Latin script, Punjabi as written in India and Azerbaijani's own Latin script. A tag
// naming nothing, empty or unparseable, is left to right.
func TestDirection_IsTheTagsScripts(t *testing.T) {
	for tag, want := range map[string]string{
		"ar":         "rtl",
		"ar-EG":      "rtl",
		"ar-SA":      "rtl",
		"he":         "rtl",
		"fa":         "rtl",
		"ur":         "rtl",
		"pa-PK":      "rtl",
		"az-Arab":    "rtl",
		"yi":         "rtl",
		"dv":         "rtl",
		"ar-Latn":    "ltr",
		"pa":         "ltr",
		"az":         "ltr",
		"en-US":      "ltr",
		"sr-Cyrl":    "ltr",
		"und":        "ltr",
		"":           "ltr",
		"not a tag!": "ltr",
	} {
		t.Run(tag, func(t *testing.T) {
			assert.Equal(t, want, i18n.Direction(tag))
		})
	}
}

// Every language Goiabada ships is read left to right but Arabic, which is read right to left.
func TestDirection_EveryBuiltInLanguageButArabicIsLeftToRight(t *testing.T) {
	assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "sw", "zh-Hans"},
		i18n.CatalogTags())
	for _, tag := range i18n.CatalogTags() {
		want := "ltr"
		if tag == "ar" {
			want = "rtl"
		}
		assert.Equal(t, want, i18n.Direction(tag), tag)
	}
}
