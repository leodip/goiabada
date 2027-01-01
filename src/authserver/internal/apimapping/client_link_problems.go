package apimapping

import (
	"context"

	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
)

// clientLinkProblems reports a stored link that would be refused on edit.
// Never repeat the address in the message, since it may carry credentials.
func clientLinkProblems(ctx context.Context, uri, invalidCode string) []api.URIProblemResponse {
	if uri == "" || urlmatch.ParseClientLink(uri) != nil {
		return []api.URIProblemResponse{}
	}
	rule := urlmatch.RedirectURIRuleInvalidSyntax
	if urlmatch.HasHTTPUserinfo(uri) {
		rule = urlmatch.RedirectURIRuleUserinfo
	}
	return []api.URIProblemResponse{{
		Rule:    string(rule),
		Message: i18n.NewLocalizedError(invalidCode, nil).Localize(ctx),
	}}
}
