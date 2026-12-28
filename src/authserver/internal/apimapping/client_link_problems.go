package apimapping

import (
	"context"

	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/rfc3986"
)

type clientLinkRule struct {
	invalid string
}

var (
	clientWebsiteLinkRule = clientLinkRule{i18n.ErrCodeClientWebsiteURLInvalid}
	clientPrivacyLinkRule = clientLinkRule{i18n.ErrCodeClientPrivacyPolicyURLInvalid}
	clientTermsLinkRule   = clientLinkRule{i18n.ErrCodeClientTermsOfServiceURLInvalid}
)

// clientLinkProblems reports whether a stored client document link breaks the current RFC 3986
// link rule. A legacy value remains renderable and can be saved back unchanged, so the problem is
// reported on reads rather than turning the stored value into a server error.
func clientLinkProblems(ctx context.Context, rule clientLinkRule, uri string) []api.URIProblemResponse {
	if uri == "" || rfc3986.IsHTTPLink(uri) {
		return []api.URIProblemResponse{}
	}
	return []api.URIProblemResponse{{
		Rule:    string(urlmatch.RedirectURIRuleInvalidSyntax),
		Message: i18n.NewLocalizedError(rule.invalid, nil).Localize(ctx),
	}}
}
