package render

import (
	"context"

	"github.com/leodip/goiabada/core/displayfmt"
)

// ScopeWord is one scope of a consent with its plain wording, empty when the catalog has none.
type ScopeWord = displayfmt.ScopeWord

func scopeList(ctx context.Context, scope string) []ScopeWord {
	return displayfmt.ScopeList(ctx, scope)
}
