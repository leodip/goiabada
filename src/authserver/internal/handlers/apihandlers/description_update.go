package apihandlers

import "strings"

// resolveUpdatedDescription preserves an unchanged stored description (or client display name)
// verbatim, including outer whitespace and exact line endings, while trimming outer whitespace on
// genuine edits (#1202 decisions 1 and 10).
func resolveUpdatedDescription(stored, submitted string) string {
	if submitted == stored {
		return stored
	}
	return strings.TrimSpace(submitted)
}
