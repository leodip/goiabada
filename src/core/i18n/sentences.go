package i18n

import (
	"context"
	"strings"
)

// JoinSentences joins the non-empty sentences with the separator the page's language writes
// between sentences (common.sentence_separator): nothing in Japanese and Simplified Chinese, and a
// space in every other built-in language (#931 decision 1). It joins plain text with no direction
// isolation, so a right-to-left page's sentences stay byte for byte as they were when code wrote a
// literal space.
func JoinSentences(ctx context.Context, sentences ...string) string {
	var nonEmpty []string
	for _, s := range sentences {
		if s != "" {
			nonEmpty = append(nonEmpty, s)
		}
	}
	if len(nonEmpty) == 0 {
		return ""
	}
	if len(nonEmpty) == 1 {
		return nonEmpty[0]
	}
	return strings.Join(nonEmpty, T(ctx, "common.sentence_separator"))
}
