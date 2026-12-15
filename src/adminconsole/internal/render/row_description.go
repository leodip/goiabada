package render

import (
	"strings"

	"golang.org/x/text/unicode/bidi"
)

// RowDescriptionMaxLines is the maximum number of logical lines shown directly in a table row
// before remaining lines are placed behind a native disclosure control (#1202 decision 8).
const RowDescriptionMaxLines = 3

// RowDescription holds a row description split for display: up to three logical lines in Preview
// and any remaining lines in Rest behind a native disclosure, together with the whole-text
// direction shared across both portions when split (#1202 decision 8).
type RowDescription struct {
	// Preview holds the entire normalized description when HasMore is false, or the first three
	// logical lines joined by LF when HasMore is true.
	Preview string
	// Rest holds logical lines 4..N joined by LF when HasMore is true, and empty otherwise.
	Rest string
	// HasMore is true when the description spans more than RowDescriptionMaxLines logical lines.
	HasMore bool
	// Dir is the whole-text first-strong direction ("ltr" or "rtl", HTML §3.2.6.4 / UAX #9)
	// applied to both <bdi> portions when HasMore is true so both inherit the direction of the
	// complete description even when the first strong character follows the split. Empty when
	// HasMore is false so a single unsplit <bdi> stays bare for automatic direction.
	Dir string
}

// FirstStrongDirection returns "rtl" or "ltr" from the first strong directional rune of s
// (Unicode Bidirectional_Class R/AL vs L, defaulting to "ltr" when none is present), matching
// HTML Living Standard §3.2.6.4 for dir="auto".
func FirstStrongDirection(s string) string {
	for _, r := range s {
		props, _ := bidi.LookupRune(r)
		switch props.Class() {
		case bidi.R, bidi.AL:
			return "rtl"
		case bidi.L:
			return "ltr"
		}
	}
	return "ltr"
}

// SplitRowDescription normalizes CRLF and lone CR to LF (counting each as one break and blank
// lines as lines) and splits descriptions exceeding RowDescriptionMaxLines logical lines into a
// three-line Preview and a Rest sharing the whole description's first-strong direction.
func SplitRowDescription(s string) RowDescription {
	if s == "" {
		return RowDescription{}
	}
	normalized := NormalizeDescriptionLineEndings(s)
	lines := strings.Split(normalized, "\n")
	if len(lines) <= RowDescriptionMaxLines {
		return RowDescription{Preview: normalized}
	}
	return RowDescription{
		Preview: strings.Join(lines[:RowDescriptionMaxLines], "\n"),
		Rest:    strings.Join(lines[RowDescriptionMaxLines:], "\n"),
		HasMore: true,
		Dir:     FirstStrongDirection(normalized),
	}
}
