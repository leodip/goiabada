package render

import "strings"

// NormalizeDescriptionLineEndings converts CRLF and lone CR line breaks to LF, matching HTML's
// textarea API value normalization (HTML Living Standard §4.10.11).
func NormalizeDescriptionLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// DescriptionHasLineBreak reports whether s contains an LF or CR line break.
func DescriptionHasLineBreak(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

// UseMultilineDescription reports whether a description editor should render a multiline textarea:
// true whenever the stored/loaded original or the current draft contains a line break, so existing
// multiline descriptions stay multiline across refusals even when a draft is reduced to one line
// (#1192 decision 3).
func UseMultilineDescription(original, draft string) bool {
	return DescriptionHasLineBreak(original) || DescriptionHasLineBreak(draft)
}

// ResolveSubmittedDescription compares browser-normalized line endings between original and
// submitted (HTML Living Standard §4.10.11 and §4.10.22.6). When unchanged, it returns original
// verbatim and changed=false so an unrelated save preserves exact internal LF, CRLF or lone CR.
// When genuinely edited, it normalizes line breaks to LF with outer trimming and returns
// changed=true so the API's length and angle-bracket checks see LF line breaks (#1192 decision 3).
func ResolveSubmittedDescription(original, submitted string) (string, bool) {
	normalizedSubmitted := NormalizeDescriptionLineEndings(submitted)
	if normalizedSubmitted == NormalizeDescriptionLineEndings(original) {
		return original, false
	}
	return strings.TrimSpace(normalizedSubmitted), true
}
