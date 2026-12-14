package render

import "strings"

// NormalizeDescriptionLineEndings converts CRLF and lone CR line breaks to LF, matching HTML's
// textarea API value normalization (HTML Living Standard §4.10.11).
func NormalizeDescriptionLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// ResolveSubmittedDescription compares browser-normalized line endings between original and
// submitted before trimming (HTML Living Standard §4.10.11 and §4.10.22.6). When unchanged, it
// returns original verbatim and changed=false so an unrelated save preserves exact line endings
// and outer whitespace. When edited (including creation with original=""), it normalizes line
// breaks to LF with outer trimming and returns changed=true so the API's 100 UTF-16 code unit and
// angle-bracket checks see LF line breaks (#1202 decisions 1 and 9).
func ResolveSubmittedDescription(original, submitted string) (string, bool) {
	normalizedSubmitted := NormalizeDescriptionLineEndings(submitted)
	if normalizedSubmitted == NormalizeDescriptionLineEndings(original) {
		return original, false
	}
	return strings.TrimSpace(normalizedSubmitted), true
}
