package apimapping

import (
	"context"
	"net/url"

	"github.com/leodip/goiabada/authserver/internal/errcode"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/api"
	"github.com/leodip/goiabada/core/i18n"
	"github.com/leodip/goiabada/core/loopback"
	"github.com/leodip/goiabada/core/rfc3986"
)

// redirectURIProblems reports the new rules a stored redirect URI or sign-out redirect URI breaks,
// in check order, with each message rendered in the caller's language (#712 decisions 4 and 19).
//
// A stored row is first held to the older checks (it parses with url.ParseRequestURI, it is an
// absolute redirect URI, and it is not plain http off loopback): one that fails any of them gets
// an empty slice because it already receives nothing and already blocks the save of its list by
// name. When a row carries http or https userinfo, every message on that row uses the no-URI
// wording so neither the URI nor its password is repeated.
//
// Always returns a non-nil slice so the JSON wire representation is [] when empty, never null.
func redirectURIProblems(ctx context.Context, uri string, list urlmatch.RedirectURIList) []api.URIProblemResponse {
	if _, err := url.ParseRequestURI(uri); err != nil {
		return []api.URIProblemResponse{}
	}
	if !urlmatch.IsAbsoluteRedirectURI(uri) {
		return []api.URIProblemResponse{}
	}
	if loopback.IsPlainHTTPOff(uri) {
		return []api.URIProblemResponse{}
	}

	problems := urlmatch.CheckRedirectURIRules(uri, list)
	if len(problems) == 0 {
		return []api.URIProblemResponse{}
	}

	hasUserinfo := problems[0].Rule == urlmatch.RedirectURIRuleUserinfo
	responses := make([]api.URIProblemResponse, 0, len(problems))
	for _, problem := range problems {
		responses = append(responses, api.URIProblemResponse{
			Rule:    string(problem.Rule),
			Message: redirectURIProblemMessage(ctx, uri, list, problem, hasUserinfo),
		})
	}
	return responses
}

func redirectURIProblemMessage(ctx context.Context, uri string, list urlmatch.RedirectURIList,
	problem urlmatch.RedirectURIProblem, omitURI bool) string {
	switch problem.Rule {
	case urlmatch.RedirectURIRuleUserinfo:
		switch list {
		case urlmatch.RedirectURIListPostLogout:
			return i18n.NewLocalizedError(i18n.ErrCodeClientPostLogoutRedirectURIUserinfo, nil).Localize(ctx)
		case urlmatch.RedirectURIListAccountReturn:
			return i18n.NewLocalizedError(i18n.ErrCodeClientAccountReturnURIUserinfo, nil).Localize(ctx)
		default:
			return i18n.NewLocalizedError(i18n.ErrCodeClientRedirectURIUserinfo, nil).Localize(ctx)
		}
	case urlmatch.RedirectURIRuleInvalidSyntax:
		switch list {
		case urlmatch.RedirectURIListPostLogout:
			if omitURI {
				return i18n.NewLocalizedError(errcode.ClientPostLogoutRedirectURIInvalidSyntaxNoURI, nil).Localize(ctx)
			}
			return i18n.NewLocalizedError(i18n.ErrCodeClientPostLogoutRedirectURIInvalidSyntax, map[string]any{"uri": uri}).Localize(ctx)
		case urlmatch.RedirectURIListAccountReturn:
			if omitURI {
				return i18n.NewLocalizedError(errcode.ClientAccountReturnURIInvalidSyntaxNoURI, nil).Localize(ctx)
			}
			return i18n.NewLocalizedError(i18n.ErrCodeClientAccountReturnURIInvalidSyntax, map[string]any{"uri": uri}).Localize(ctx)
		default:
			if omitURI {
				return i18n.NewLocalizedError(errcode.ClientRedirectURIInvalidSyntaxNoURI, nil).Localize(ctx)
			}
			return i18n.NewLocalizedError(i18n.ErrCodeClientRedirectURIInvalidSyntax, map[string]any{"uri": uri}).Localize(ctx)
		}
	case urlmatch.RedirectURIRuleReservedQueryParameter:
		if omitURI {
			return i18n.NewLocalizedError(errcode.ClientRedirectURIReservedQueryParameterNoURI, map[string]any{"parameter": problem.Parameter}).Localize(ctx)
		}
		return i18n.NewLocalizedError(i18n.ErrCodeClientRedirectURIReservedQueryParameter, map[string]any{"uri": uri, "parameter": problem.Parameter}).Localize(ctx)
	default:
		return ""
	}
}

// backchannelLogoutURIProblems reports whether a client's stored back-channel logout URI breaks
// RFC 3986 section 4.3 absolute-URI syntax (#712 decisions 9 and 10).
//
// As with redirectURIProblems, a stored URI is first held to the older check
// (urlmatch.CheckBackchannelLogoutURI): one that fails it already receives no logout tokens and
// already blocks the save by its older code, so it gets []. Always returns a non-nil slice so the
// JSON wire representation is [] when empty, never null.
func backchannelLogoutURIProblems(ctx context.Context, client *record.Client) []api.URIProblemResponse {
	if client.BackchannelLogoutURI == "" {
		return []api.URIProblemResponse{}
	}
	allowHTTP := urlmatch.BackchannelLogoutHTTPAllowed(client.IsPublic, client.CreatedViaDCR)
	if urlmatch.CheckBackchannelLogoutURI(client.BackchannelLogoutURI, allowHTTP) != urlmatch.BackchannelLogoutURIAcceptable {
		return []api.URIProblemResponse{}
	}
	if rfc3986.IsAbsoluteURI(client.BackchannelLogoutURI) {
		return []api.URIProblemResponse{}
	}
	return []api.URIProblemResponse{
		{
			Rule:    string(urlmatch.RedirectURIRuleInvalidSyntax),
			Message: i18n.NewLocalizedError(i18n.ErrCodeClientBackchannelLogoutURIInvalidSyntax, nil).Localize(ctx),
		},
	}
}
