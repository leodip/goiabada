package i18n

import (
	"context"

	"golang.org/x/text/language"
)

// rightToLeftScripts are the ISO 15924 codes of the scripts in use today that are written right to
// left: Adlam, Arabic and its Nastaliq form, Hebrew, Mandaic, Mende Kikakui, N'Ko, Hanifi Rohingya,
// Samaritan, Syriac, Thaana and Yezidi.
var rightToLeftScripts = map[string]bool{
	"Adlm": true, "Arab": true, "Aran": true, "Hebr": true, "Mand": true, "Mend": true, "Nkoo": true,
	"Rohg": true, "Samr": true, "Syrc": true, "Thaa": true, "Yezi": true,
}

// Direction returns the direction text in the language of tag is read in, "rtl" or "ltr", for a
// document's dir attribute beside its lang (#936). It is the direction of the tag's script, the one
// it names or the one its language and region are most likely written in: ar, ar-EG, he, fa, ur,
// pa-PK and az-Arab are right to left, and ar-Latn, pa and az left to right. A tag that does not
// parse, or names no language, is left to right.
func Direction(tag string) string {
	t, err := language.Parse(tag)
	if err != nil {
		return "ltr"
	}
	script, _ := t.Script()
	if rightToLeftScripts[script.String()] {
		return "rtl"
	}
	return "ltr"
}

// WithRightToLeftStandIn attaches the right-to-left stand-in, for tests: a page language whose
// catalog tag is ar and whose text is English, by the fallback every catalog has, so a test draws a
// whole right-to-left page through the real renderers before a right-to-left catalog ships (#936
// decision 1). No user or operator can reach it: ar is no built-in catalog, so neither CatalogTags
// nor IsCatalogTag names it. Like a user's page language, a later WithLocale call leaves it in place.
func WithRightToLeftStandIn(ctx context.Context) context.Context {
	return attachLocale(ctx, &translator{bundle: builtIn(), tag: language.Arabic}, "ar", true, true)
}
