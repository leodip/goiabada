package recovery

import (
	"context"
	"database/sql"
	"log/slog"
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

// checkAdminConsoleBaseURL holds all three addresses derived from baseURL to the Admin API's rules
// for a newly added address on each list: the bare URL on the sign-out redirect URI and Account
// return URI lists, and baseURL+"/auth/callback" on the redirect URI list (#738 decisions 7, 12
// and 14; #1277).
func checkAdminConsoleBaseURL(baseURL string) error {
	if err := checkAdminConsoleURI(baseURL, baseURL, urlmatch.RedirectURIListPostLogout); err != nil {
		return err
	}
	if err := checkAdminConsoleURI(baseURL, baseURL, urlmatch.RedirectURIListAccountReturn); err != nil {
		return err
	}
	return checkAdminConsoleURI(baseURL, baseURL+"/auth/callback", urlmatch.RedirectURIListRedirect)
}

func checkAdminConsoleURI(displayURL, uri string, list urlmatch.RedirectURIList) error {
	// Any "@" anywhere in the raw text (of either the configured console URL or the derived
	// address) is treated as possible credentials and suppresses repeating the URL (#738
	// decision 14, #1034).
	omitURL := urlmatch.OmitURIInRefusal(displayURL) || urlmatch.OmitURIInRefusal(uri)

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
		return refuseWithRule("is empty: it must be an absolute URI")
	}
	if uri != trimmed {
		return refuseWithRule("has leading or trailing white space, which is not permitted")
	}
	if len(uri) > record.RedirectURIMaxBytes {
		listName := "redirect URI"
		switch list {
		case urlmatch.RedirectURIListPostLogout:
			listName = "sign-out redirect URI"
		case urlmatch.RedirectURIListAccountReturn:
			listName = "account return URI"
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

// AdminConsoleURIsStatus describes whether baseURL's derived callback, sign-out and Account return
// addresses are registered on admin-console-client, using exact byte-for-byte membership (#738
// decision 9, #1277). Both the recovery action and the auth server's startup check call
// CheckAdminConsoleClientURIs so "missing" means the same thing to both and a successful recovery
// silences the startup warning.
type AdminConsoleURIsStatus struct {
	RedirectURI                  string
	PostLogoutRedirectURI        string
	AccountReturnURI             string
	RedirectURIMissing           bool
	PostLogoutRedirectURIMissing bool
	AccountReturnURIMissing      bool
	OtherRedirectURICount        int
	OtherPostLogoutURICount      int
	OtherAccountReturnURICount   int
}

// CheckAdminConsoleClientURIs compares baseURL's derived callback (baseURL+"/auth/callback") and
// bare sign-out and Account return URL against client's loaded RedirectURIs,
// PostLogoutRedirectURIs and AccountReturnURIs, byte for byte with no trimming.
func CheckAdminConsoleClientURIs(client *record.Client, baseURL string) AdminConsoleURIsStatus {
	redirectURI := baseURL + "/auth/callback"
	postLogoutURI := baseURL
	accountReturnURI := baseURL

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

	hasAccountReturn := false
	otherAccountReturns := 0
	for _, ar := range client.AccountReturnURIs {
		if ar.URI == accountReturnURI {
			hasAccountReturn = true
		} else {
			otherAccountReturns++
		}
	}

	return AdminConsoleURIsStatus{
		RedirectURI:                  redirectURI,
		PostLogoutRedirectURI:        postLogoutURI,
		AccountReturnURI:             accountReturnURI,
		RedirectURIMissing:           !hasRedirect,
		PostLogoutRedirectURIMissing: !hasPostLogout,
		AccountReturnURIMissing:      !hasAccountReturn,
		OtherRedirectURICount:        otherRedirects,
		OtherPostLogoutURICount:      otherPostLogouts,
		OtherAccountReturnURICount:   otherAccountReturns,
	}
}

// adminConsoleURIsChange is what registerAdminConsoleURIs did inside the transaction, for the
// post-commit audit records and the returned Outcome.
type adminConsoleURIsChange struct {
	outcome AdminConsoleURIsOutcome
}

// registerAdminConsoleURIs adds baseURL+"/auth/callback" to admin-console-client's redirect URIs
// and baseURL to its sign-out redirect URIs and Account return URIs when missing, inside tx,
// leaving every other stored address in place (#738 decisions 1, 5 and 12; #1277). The caller
// holds AcquireManagePermissionRow on tx, matching the Admin API's list saves so concurrent list
// updates serialize cleanly. It reads afresh on every call, so it is safe to rerun after a
// deadlock.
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
	if err := database.ClientLoadAccountReturnURIs(ctx, tx, client); err != nil {
		return adminConsoleURIsChange{}, errs.Wrap(err, "unable to read the admin console client's account return URIs")
	}

	status := CheckAdminConsoleClientURIs(client, baseURL)

	totalRedirects := len(client.RedirectURIs)
	if status.RedirectURIMissing {
		if err := database.CreateRedirectURI(ctx, tx, &record.RedirectURI{
			ClientID: client.ID,
			URI:      status.RedirectURI,
		}); err != nil {
			return adminConsoleURIsChange{}, errs.Wrap(err, "unable to save the admin console redirect URI")
		}
		totalRedirects++
	}

	totalPostLogouts := len(client.PostLogoutRedirectURIs)
	if status.PostLogoutRedirectURIMissing {
		if err := database.CreatePostLogoutRedirectURI(ctx, tx, &record.PostLogoutRedirectURI{
			ClientID: client.ID,
			URI:      status.PostLogoutRedirectURI,
		}); err != nil {
			return adminConsoleURIsChange{}, errs.Wrap(err, "unable to save the admin console sign-out redirect URI")
		}
		totalPostLogouts++
	}

	totalAccountReturns := len(client.AccountReturnURIs)
	if status.AccountReturnURIMissing {
		if err := database.CreateAccountReturnURI(ctx, tx, &record.AccountReturnURI{
			ClientID: client.ID,
			URI:      status.AccountReturnURI,
		}); err != nil {
			return adminConsoleURIsChange{}, errs.Wrap(err, "unable to save the admin console account return URI")
		}
		totalAccountReturns++
	}

	return adminConsoleURIsChange{
		outcome: AdminConsoleURIsOutcome{
			ClientID:                   client.ID,
			BaseURL:                    baseURL,
			RedirectURI:                status.RedirectURI,
			PostLogoutRedirectURI:      status.PostLogoutRedirectURI,
			AccountReturnURI:           status.AccountReturnURI,
			RedirectURIAdded:           status.RedirectURIMissing,
			PostLogoutRedirectURIAdded: status.PostLogoutRedirectURIMissing,
			AccountReturnURIAdded:      status.AccountReturnURIMissing,
			OtherRedirectURICount:      status.OtherRedirectURICount,
			OtherPostLogoutURICount:    status.OtherPostLogoutURICount,
			OtherAccountReturnURICount: status.OtherAccountReturnURICount,
			TotalRedirectURICount:      totalRedirects,
			TotalPostLogoutURICount:    totalPostLogouts,
			TotalAccountReturnURICount: totalAccountReturns,
		},
	}, nil
}

// logAdminConsoleURIsChange records updated_redirect_uris, updated_post_logout_redirect_uris and
// updated_account_return_uris after commit, one for each list that received an address, with
// client_id and command as actor (#738 decision 6, #1277). A list that got no address gets no
// record.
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
	if change.outcome.AccountReturnURIAdded {
		auditLogger.Log(ctx, audit.EventUpdatedAccountReturnURIs, map[string]interface{}{
			"client_id": change.outcome.ClientID,
			"command":   Actor,
		})
	}
}

// AccountReturnURISeedDatabase is the narrow port EnsureAdminConsoleAccountReturnURI uses at
// authserver startup. data.Database satisfies it.
type AccountReturnURISeedDatabase interface {
	RunInTransaction(ctx context.Context, fn func(tx *sql.Tx) error) error
	AcquireManagePermissionRow(ctx context.Context, tx *sql.Tx) (int64, error)
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	ClientLoadAccountReturnURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	CreateAccountReturnURI(ctx context.Context, tx *sql.Tx, accountReturnURI *record.AccountReturnURI) error
}

// EnsureAdminConsoleAccountReturnURI idempotently seeds admin-console-client's Account return URI
// on startup when the client has zero Account return URIs (such as an upgraded deployment that
// migrated through 000118 before #1277). When the client already holds any Account return URI it
// leaves the list untouched so operator edits are preserved.
//
// adminConsoleBaseURL is held to the Admin API's Account return URI rules up front; an invalid URL
// is logged as a warning (redacting any value containing "@") and skipped without writing. The
// transaction takes AcquireManagePermissionRow first, matching HandleClientAccountReturnURIsPut
// and keeping MySQL's snapshot unfixed across the wait. When a row is inserted, an
// updated_account_return_uris audit event is emitted after commit.
func EnsureAdminConsoleAccountReturnURI(ctx context.Context, database AccountReturnURISeedDatabase,
	auditLogger AuditLogger, adminConsoleBaseURL string) (bool, error) {

	if err := CheckAdminConsoleURI(adminConsoleBaseURL, urlmatch.RedirectURIListAccountReturn); err != nil {
		slog.WarnContext(ctx, "skipping startup seed of admin console account return URI because the configured console URL is invalid",
			"client_identifier", builtin.AdminConsoleClientIdentifier,
			"admin_console_base_url", redactURLForLog(adminConsoleBaseURL),
			"error", err)
		return false, nil
	}

	var seeded bool
	var clientID int64
	err := database.RunInTransaction(ctx, func(tx *sql.Tx) error {
		seeded = false
		clientID = 0
		if _, lockErr := database.AcquireManagePermissionRow(ctx, tx); lockErr != nil {
			return errs.Wrap(lockErr, "unable to acquire the manage permission row")
		}
		client, readErr := database.GetClientByClientIdentifier(ctx, tx, builtin.AdminConsoleClientIdentifier)
		if readErr != nil {
			return errs.Wrap(readErr, "unable to read the admin console client")
		}
		if client == nil {
			return nil
		}
		if loadErr := database.ClientLoadAccountReturnURIs(ctx, tx, client); loadErr != nil {
			return errs.Wrap(loadErr, "unable to read the admin console client's account return URIs")
		}
		if len(client.AccountReturnURIs) > 0 {
			return nil
		}
		if createErr := database.CreateAccountReturnURI(ctx, tx, &record.AccountReturnURI{
			ClientID: client.ID,
			URI:      adminConsoleBaseURL,
		}); createErr != nil {
			return errs.Wrap(createErr, "unable to save the admin console account return URI")
		}
		seeded = true
		clientID = client.ID
		return nil
	})
	if err != nil {
		return false, err
	}
	if seeded {
		if auditLogger != nil {
			auditLogger.Log(ctx, audit.EventUpdatedAccountReturnURIs, map[string]interface{}{
				"client_id": clientID,
				"command":   StartupActor,
			})
		}
		slog.InfoContext(ctx, "seeded admin console account return URI on startup",
			"client_identifier", builtin.AdminConsoleClientIdentifier,
			"admin_console_base_url", redactURLForLog(adminConsoleBaseURL))
	}
	return seeded, nil
}

func redactURLForLog(raw string) string {
	if urlmatch.OmitURIInRefusal(raw) {
		return "[redacted]"
	}
	return raw
}
