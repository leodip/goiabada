package recovery

import (
	"context"
	"database/sql"
	"net/url"
	"strings"

	"github.com/leodip/goiabada/authserver/internal/audit"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/builtin"
	"github.com/leodip/goiabada/core/errs"
	"github.com/leodip/goiabada/core/loopback"
)

const adminConsoleURLSetting = "GOIABADA_ADMINCONSOLE_BASEURL (--adminconsole-baseurl)"

// CheckAdminConsoleURI checks one address against the Admin API's rules for a newly added address
// stored unchanged on list, returning a *RefusedError when refused (#738 decisions 7 and 14).
//
// The Admin API trims leading and trailing white space from a newly added address before storing
// it; this command registers the address byte for byte, so any value trimming would change is
// refused here. A refusal repeats the value unless its raw text contains "@" anywhere (RFC 3986
// section 3.2.1), and never includes a parser's own error text.
func CheckAdminConsoleURI(uri string, list urlmatch.RedirectURIList) error {
	return checkAdminConsoleURI(uri, uri, list)
}

// checkAdminConsoleBaseURL holds both addresses derived from baseURL to the Admin API's rules for
// a newly added address on each list: the bare URL on the sign-out redirect URI list and
// baseURL+"/auth/callback" on the redirect URI list (#738 decisions 7, 12 and 14).
func checkAdminConsoleBaseURL(baseURL string) error {
	if err := checkAdminConsoleURI(baseURL, baseURL, urlmatch.RedirectURIListPostLogout); err != nil {
		return err
	}
	return checkAdminConsoleURI(baseURL, baseURL+"/auth/callback", urlmatch.RedirectURIListRedirect)
}

func checkAdminConsoleURI(displayURL, uri string, list urlmatch.RedirectURIList) error {
	// Any "@" anywhere in the raw text (of either the configured console URL or the derived
	// address) is treated as possible credentials and suppresses repeating the URL (#738
	// decision 14).
	omitURL := strings.Contains(displayURL, "@") || strings.Contains(uri, "@")

	refuseWithRule := func(ruleFormat string, args ...any) error {
		if omitURL {
			return refused(adminConsoleURLSetting+" "+ruleFormat, args...)
		}
		allArgs := make([]any, 0, len(args)+1)
		allArgs = append(allArgs, displayURL)
		allArgs = append(allArgs, args...)
		return refused(adminConsoleURLSetting+" %q "+ruleFormat, allArgs...)
	}

	trimmed := strings.TrimSpace(uri)
	if trimmed == "" {
		return refused("%s is empty: it must be an absolute URI", adminConsoleURLSetting)
	}
	if uri != trimmed {
		return refuseWithRule("has leading or trailing white space, which is not permitted")
	}
	if len(uri) > record.RedirectURIMaxBytes {
		listName := "redirect URI"
		if list == urlmatch.RedirectURIListPostLogout {
			listName = "sign-out redirect URI"
		}
		return refuseWithRule("produces a %s of %d bytes, exceeding the %d-byte maximum",
			listName, len(uri), record.RedirectURIMaxBytes)
	}
	// Never include parseErr: Go's net/url error text repeats the raw input, credentials included.
	if _, parseErr := url.ParseRequestURI(uri); parseErr != nil {
		return refuseWithRule("is not a valid URI")
	}
	if !urlmatch.IsAbsoluteRedirectURI(uri) {
		return refuseWithRule("must be an absolute URI with a scheme, no fragment, well-formed percent-escapes, and a host for http or https")
	}

	problems := urlmatch.CheckRedirectURIRules(uri, list)
	hasUserinfo := len(problems) > 0 && problems[0].Rule == urlmatch.RedirectURIRuleUserinfo
	if hasUserinfo {
		return refused("%s must not contain user info (RFC 9110 section 4.2.4)", adminConsoleURLSetting)
	}
	if loopback.IsPlainHTTPOff(uri) {
		return refuseWithRule("must not use plain http on a host other than the loopback interface (127.0.0.1, [::1] or localhost)")
	}
	for _, problem := range problems {
		switch problem.Rule {
		case urlmatch.RedirectURIRuleInvalidSyntax:
			return refuseWithRule("does not conform to RFC 3986 section 4.3 absolute-URI syntax")
		case urlmatch.RedirectURIRuleReservedQueryParameter:
			return refuseWithRule("contains the reserved authorization response query parameter %q", problem.Parameter)
		}
	}
	return nil
}

// adminConsoleURIsChange is what registerAdminConsoleURIs did inside the transaction, for the
// post-commit audit records and the returned Outcome.
type adminConsoleURIsChange struct {
	outcome AdminConsoleURIsOutcome
}

// registerAdminConsoleURIs adds baseURL+"/auth/callback" to admin-console-client's redirect URIs
// and baseURL to its sign-out redirect URIs when missing, inside tx, leaving every other stored
// address in place (#738 decisions 1, 5 and 12). No row lock is taken on the client, matching the
// Admin API's list saves. It reads afresh on every call, so it is safe to rerun after a deadlock.
func registerAdminConsoleURIs(ctx context.Context, database Database, tx *sql.Tx, baseURL string) (adminConsoleURIsChange, error) {
	client, err := database.GetClientByClientIdentifier(ctx, tx, builtin.AdminConsoleClientIdentifier)
	if err != nil {
		return adminConsoleURIsChange{}, errs.Wrap(err, "unable to read the admin console client")
	}
	if client == nil {
		return adminConsoleURIsChange{}, refused("the database holds no %s client, so there is no "+
			"admin console client to register redirect URIs on", builtin.AdminConsoleClientIdentifier)
	}
	if err := database.ClientLoadRedirectURIs(ctx, tx, client); err != nil {
		return adminConsoleURIsChange{}, errs.Wrap(err, "unable to read the admin console client's redirect URIs")
	}
	if err := database.ClientLoadPostLogoutRedirectURIs(ctx, tx, client); err != nil {
		return adminConsoleURIsChange{}, errs.Wrap(err, "unable to read the admin console client's sign-out redirect URIs")
	}

	redirectURI := baseURL + "/auth/callback"
	postLogoutURI := baseURL

	hasRedirect := false
	otherRedirects := 0
	for _, ru := range client.RedirectURIs {
		if ru.URI == redirectURI {
			hasRedirect = true
		} else {
			otherRedirects++
		}
	}

	hasPostLogout := false
	otherPostLogouts := 0
	for _, pl := range client.PostLogoutRedirectURIs {
		if pl.URI == postLogoutURI {
			hasPostLogout = true
		} else {
			otherPostLogouts++
		}
	}

	totalRedirects := len(client.RedirectURIs)
	if !hasRedirect {
		if err := database.CreateRedirectURI(ctx, tx, &record.RedirectURI{
			ClientID: client.ID,
			URI:      redirectURI,
		}); err != nil {
			return adminConsoleURIsChange{}, errs.Wrap(err, "unable to save the admin console redirect URI")
		}
		totalRedirects++
	}

	totalPostLogouts := len(client.PostLogoutRedirectURIs)
	if !hasPostLogout {
		if err := database.CreatePostLogoutRedirectURI(ctx, tx, &record.PostLogoutRedirectURI{
			ClientID: client.ID,
			URI:      postLogoutURI,
		}); err != nil {
			return adminConsoleURIsChange{}, errs.Wrap(err, "unable to save the admin console sign-out redirect URI")
		}
		totalPostLogouts++
	}

	return adminConsoleURIsChange{
		outcome: AdminConsoleURIsOutcome{
			ClientID:                   client.ID,
			BaseURL:                    baseURL,
			RedirectURI:                redirectURI,
			PostLogoutRedirectURI:      postLogoutURI,
			RedirectURIAdded:           !hasRedirect,
			PostLogoutRedirectURIAdded: !hasPostLogout,
			OtherRedirectURICount:      otherRedirects,
			OtherPostLogoutURICount:    otherPostLogouts,
			TotalRedirectURICount:      totalRedirects,
			TotalPostLogoutURICount:    totalPostLogouts,
		},
	}, nil
}

// logAdminConsoleURIsChange records updated_redirect_uris and updated_post_logout_redirect_uris
// after commit, one for each list that received an address, with client_id and command as actor
// (#738 decision 6). A list that got no address gets no record.
func logAdminConsoleURIsChange(ctx context.Context, auditLogger AuditLogger, change adminConsoleURIsChange) {
	if change.outcome.RedirectURIAdded {
		auditLogger.Log(ctx, audit.EventUpdatedRedirectURIs, map[string]interface{}{
			"client_id": change.outcome.ClientID,
			"command":   Actor,
		})
	}
	if change.outcome.PostLogoutRedirectURIAdded {
		auditLogger.Log(ctx, audit.EventUpdatedPostLogoutRedirectURIs, map[string]interface{}{
			"client_id": change.outcome.ClientID,
			"command":   Actor,
		})
	}
}
