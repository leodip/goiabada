package apihandlers

import "strings"

// resolveUpdatedDescription preserves an unchanged stored description verbatim, including outer
// whitespace and exact line endings, while trimming outer whitespace on genuine edits (#1202
// decision 1).
func resolveUpdatedDescription(stored, submitted string) string {
	if submitted == stored {
		return stored
	}
	return strings.TrimSpace(submitted)
}
