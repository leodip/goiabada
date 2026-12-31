package main

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/recovery"
	"github.com/leodip/goiabada/authserver/internal/urlmatch"
	"github.com/leodip/goiabada/core/builtin"
)

// redactURLWithAt returns "[redacted]" when raw contains "@" anywhere, so a misconfigured URL
// carrying user info (RFC 3986 section 3.2.1) never writes credentials to startup logs; otherwise
// it returns raw unchanged.
func redactURLWithAt(raw string) string {
	if urlmatch.OmitURIInRefusal(raw) {
		return "[redacted]"
	}
	return raw
}

// seedAdminConsoleAccountReturnURIAtStartup runs recovery.EnsureAdminConsoleAccountReturnURI at
// server startup. When a shutdown signal cancels startupCtx while it runs, it returns true so
// main can stop cleanly; any other database error is logged as a warning and startup continues
// (#1277).
func seedAdminConsoleAccountReturnURIAtStartup(ctx context.Context, database recovery.AccountReturnURISeedDatabase,
	auditLogger recovery.AuditLogger, adminConsoleBaseURL string) (stopped bool) {
	_, err := recovery.EnsureAdminConsoleAccountReturnURI(ctx, database, auditLogger, adminConsoleBaseURL)
	if err == nil {
		return false
	}
	if stoppedDuringStartup(ctx, err) {
		return true
	}
	slog.WarnContext(ctx, "unable to seed the admin console client's account return URI",
		"client_identifier", builtin.AdminConsoleClientIdentifier,
		"error", err)
	return false
}

// adminConsoleClientReader is what the start reads admin-console-client and its registered
// addresses from. data.Database satisfies it.
type adminConsoleClientReader interface {
	GetClientByClientIdentifier(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Client, error)
	ClientLoadRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadPostLogoutRedirectURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
	ClientLoadAccountReturnURIs(ctx context.Context, tx *sql.Tx, client *record.Client) error
}

// logUnregisteredAdminConsoleURIs writes one Warn record at start when admin-console-client lacks
// any of the configured console URL's addresses (its callback on the redirect URIs list, its bare
// URL on the sign-out redirect URIs list, or its address on the account return URIs list), naming
// the missing list(s) and pointing at
// `goiabada-authserver recover --register-admin-console-uris` run with this server's configuration
// (#738 decision 9). It shares the action's own notion of missing (exact byte-for-byte membership)
// so a successful recovery run with that configuration silences the warning.
//
// When the database holds no admin-console-client at all, it writes one Warn record naming the
// absent client with no registration remedy, since the command refuses such a database (#738
// decision 13). The server starts either way, writes nothing to the database, and a failed read
// stops nothing.
func logUnregisteredAdminConsoleURIs(ctx context.Context, reader adminConsoleClientReader, adminConsoleBaseURL string) {
	client, err := reader.GetClientByClientIdentifier(ctx, nil, builtin.AdminConsoleClientIdentifier)
	if err != nil {
		slog.WarnContext(ctx, "unable to read the admin console client, so its registered addresses are not checked",
			"client_identifier", builtin.AdminConsoleClientIdentifier,
			"error", err)
		return
	}
	if client == nil {
		slog.WarnContext(ctx, "the database holds no admin console client, so administrators cannot sign in to the admin console",
			"client_identifier", builtin.AdminConsoleClientIdentifier)
		return
	}
	if loadErr := reader.ClientLoadRedirectURIs(ctx, nil, client); loadErr != nil {
		slog.WarnContext(ctx, "unable to read the admin console client's redirect URIs, so its registered addresses are not checked",
			"client_identifier", builtin.AdminConsoleClientIdentifier,
			"error", loadErr)
		return
	}
	if loadErr := reader.ClientLoadPostLogoutRedirectURIs(ctx, nil, client); loadErr != nil {
		slog.WarnContext(ctx, "unable to read the admin console client's sign-out redirect URIs, so its registered addresses are not checked",
			"client_identifier", builtin.AdminConsoleClientIdentifier,
			"error", loadErr)
		return
	}
	if loadErr := reader.ClientLoadAccountReturnURIs(ctx, nil, client); loadErr != nil {
		slog.WarnContext(ctx, "unable to read the admin console client's account return URIs, so its registered addresses are not checked",
			"client_identifier", builtin.AdminConsoleClientIdentifier,
			"error", loadErr)
		return
	}

	status := recovery.CheckAdminConsoleClientURIs(client, adminConsoleBaseURL)
	var missingLists []string
	if status.RedirectURIMissing {
		missingLists = append(missingLists, "redirect URIs")
	}
	if status.PostLogoutRedirectURIMissing {
		missingLists = append(missingLists, "sign-out redirect URIs")
	}
	if status.AccountReturnURIMissing {
		missingLists = append(missingLists, "account return URIs")
	}
	if len(missingLists) == 0 {
		return
	}

	slog.WarnContext(ctx, "the admin console client is missing a registered address for the configured admin console URL",
		"client_identifier", builtin.AdminConsoleClientIdentifier,
		"admin_console_base_url", redactURLWithAt(adminConsoleBaseURL),
		"missing_lists", missingLists,
		"remedy", "run goiabada-authserver recover --register-admin-console-uris once, with this server's configuration")
}
