package i18n

import (
	"context"
	"fmt"
	"reflect"
	"unicode"
)

// The Unicode isolate characters a right-to-left catalog's sentence wraps each value in (#936
// decision 2). An isolate lays its value out as a unit of its own, so the value's punctuation stays
// at its own ends and the sentence's text around it does not reorder.
const (
	// leftToRightIsolate, U+2066 LEFT-TO-RIGHT ISOLATE, opens a value with no right-to-left letter,
	// such as an email address, a URL, a phone number or a timestamp, so it holds together left to
	// right even when it starts or ends with a digit or a sign.
	leftToRightIsolate = "\u2066"
	// firstStrongIsolate, U+2068 FIRST STRONG ISOLATE, opens a value holding a right-to-left letter,
	// such as a name in Arabic, which then takes the direction of its first strong letter.
	firstStrongIsolate = "\u2068"
	// popDirectionalIsolate, U+2069 POP DIRECTIONAL ISOLATE, closes either.
	popDirectionalIsolate = "\u2069"
)

// Isolate applies T's rule for an interpolated value to one value, for a template to write where
// markup such as <bdi> cannot go, a page's <title> or an attribute (#936 decisions 2 and 3): when the
// catalog T renders from on ctx is right to left, it answers value wrapped in U+2068 FIRST STRONG
// ISOLATE when it holds a right-to-left letter, or U+2066 LEFT-TO-RIGHT ISOLATE otherwise, closed by
// U+2069 POP DIRECTIONAL ISOLATE. In a left-to-right catalog, every built-in one, it answers value
// unchanged, as it does an empty value in any catalog.
func Isolate(ctx context.Context, value string) string {
	if !localizer(ctx).rightToLeft() {
		return value
	}
	return isolate(value)
}

// isolate wraps a non-empty value in the isolate its letters call for.
func isolate(value string) string {
	if value == "" {
		return value
	}
	if hasRightToLeftLetter(value) {
		return firstStrongIsolate + value + popDirectionalIsolate
	}
	return leftToRightIsolate + value + popDirectionalIsolate
}

// hasRightToLeftLetter reports whether s holds a letter of a script written right to left. A digit of
// such a script, an Arabic-Indic digit, is no letter, so a number written in one holds together left
// to right as numbers do.
func hasRightToLeftLetter(s string) bool {
	for _, r := range s {
		if !unicode.IsLetter(r) {
			continue
		}
		for _, script := range rightToLeftScripts {
			if unicode.Is(script, r) {
				return true
			}
		}
	}
	return false
}

// rightToLeft reports whether the translator's catalog is read right to left, which is when T
// isolates the values it substitutes. The right-to-left stand-in is, its text being English.
func (l *translator) rightToLeft() bool {
	if l == nil {
		return false
	}
	script, _ := l.tag.Script()
	_, ok := rightToLeftScripts[script.String()]
	return ok
}

// isolatedValues answers the template data a right-to-left catalog's sentence is rendered with:
// data's values, each string one (a value whose kind is string, named types included) isolated as
// the template would print it. Numbers, empty strings and every other value are kept as they are, and
// data itself is never changed, since a caller may render it again in another language.
func isolatedValues(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		if v != nil && reflect.ValueOf(v).Kind() == reflect.String {
			out[k] = isolate(fmt.Sprint(v))
			continue
		}
		out[k] = v
	}
	return out
}
