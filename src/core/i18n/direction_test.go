package i18n_test

import (
	"context"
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
	assert.Equal(t, []string{"en", "ar", "de", "es", "fr", "hi", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "zh-Hans"},
		i18n.CatalogTags())
	for _, tag := range i18n.CatalogTags() {
		want := "ltr"
		if tag == "ar" {
			want = "rtl"
		}
		assert.Equal(t, want, i18n.Direction(tag), tag)
	}
}

// The right-to-left stand-in is Hebrew written in English: a page drawn with it is marked he, read
// right to left, and its text is English. It is no built-in catalog, so no user can choose it.
func TestWithRightToLeftStandIn_IsHebrewWrittenInEnglish(t *testing.T) {
	ctx := i18n.WithRightToLeftStandIn(context.Background())

	assert.Equal(t, "he", i18n.CatalogTag(ctx))
	assert.Equal(t, "he", i18n.LocaleTag(ctx))
	assert.Equal(t, "rtl", i18n.Direction(i18n.CatalogTag(ctx)))
	assert.Equal(t, "Continue", i18n.T(ctx, "form_post.button"))
	assert.Equal(t, "Returning you to the application", i18n.T(ctx, "form_post.title"))
	assert.False(t, i18n.IsCatalogTag("he"))
}

// A request's language applied after the stand-in, as a handler applies ui_locales, leaves the page
// right to left, so a render test can draw a whole page through the handler that serves it.
func TestWithRightToLeftStandIn_OutlastsTheRequestsLanguage(t *testing.T) {
	ctx := i18n.WithRightToLeftStandIn(context.Background())

	ctx = i18n.WithLocale(ctx, true, "de")

	assert.Equal(t, "he", i18n.CatalogTag(ctx))
	assert.Equal(t, "Continue", i18n.T(ctx, "form_post.button"))
}
