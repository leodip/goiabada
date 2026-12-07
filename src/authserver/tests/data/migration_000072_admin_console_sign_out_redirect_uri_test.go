package datatests

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000072 sits between. Literals, as for 000060: nothing in production
// code names this number.
const (
	beforeAdminConsoleSignOutRedirectURI000072 = 71
	adminConsoleSignOutRedirectURI000072       = 72
)

// TestMigration000072_AdminConsoleSignOutRedirectURI holds the upgrade that moves the admin
// console's base URL from its redirect URIs to its sign-out redirect URIs (#147 decision 8), against
// a REAL engine of the configured dialect (see migration_testdb_helper_test.go).
//
// For the client admin-console-client, a redirect URI moves when that URI followed by
// /auth/callback is also one of the client's redirect URIs, which is the shape the first start
// writes. It catches the old and the new URL after a URL change made as the docs describe. Nothing
// else moves: not the callback, not an unrelated row, not a partner differing in case or by a
// trailing space, and not another client's identical pair. The down migration moves the rows back,
// and 000072 applies again after it with the same result.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000072_AdminConsoleSignOutRedirectURI
func TestMigration000072_AdminConsoleSignOutRedirectURI(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// Migrate straight to 000071 and seed via SQL rather than walking to head and rolling back
	// (#510): the down and re-apply checks below then step 000072 <-> 000071 directly.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeAdminConsoleSignOutRedirectURI000072), "migrate to 000071 on %s", dbType())

	consoleID := seedClient(t, h, "admin-console-client")
	otherID := seedClient(t, h, "portal-000072")

	seedRedirectURI := func(clientID int64, uri string) {
		_, err := h.SQL.ExecContext(ctx,
			"INSERT INTO redirect_uris (uri, client_id) VALUES ("+seedBinds(2)+")", uri, clientID)
		require.NoErrorf(t, err, "seed redirect URI %q on %s", uri, dbType())
	}

	consoleRows := []string{
		"https://admin.example.com",
		"https://admin.example.com/auth/callback",
		// The URL before a change made as the docs describe: the old pair stays registered.
		"https://old-admin.example.com",
		"https://old-admin.example.com/auth/callback",
		// Added by an operator for another purpose, with no /auth/callback partner.
		"https://admin.example.com/landing",
		// Partners only when compared without case.
		"https://admin.example.com/Case",
		"https://admin.example.com/case/auth/callback",
		// Partners only when SQL Server pads the comparison.
		"https://padded.example.com",
		"https://padded.example.com/auth/callback ",
	}
	for _, uri := range consoleRows {
		seedRedirectURI(consoleID, uri)
	}
	for _, uri := range []string{"https://admin.example.com", "https://admin.example.com/auth/callback"} {
		seedRedirectURI(otherID, uri)
	}

	unmoved := map[int64][]string{consoleID: consoleRows, otherID: {"https://admin.example.com", "https://admin.example.com/auth/callback"}}
	assertAdminConsoleRows000072(t, h, consoleID, otherID, unmoved, map[int64][]string{}, "at 000071")

	moved := map[int64][]string{
		consoleID: {
			"https://admin.example.com/auth/callback",
			"https://old-admin.example.com/auth/callback",
			"https://admin.example.com/landing",
			"https://admin.example.com/Case",
			"https://admin.example.com/case/auth/callback",
			"https://padded.example.com",
			"https://padded.example.com/auth/callback ",
		},
		otherID: {"https://admin.example.com", "https://admin.example.com/auth/callback"},
	}
	signOut := map[int64][]string{consoleID: {"https://admin.example.com", "https://old-admin.example.com"}}

	require.NoErrorf(t, h.Migrator.Migrate(ctx, adminConsoleSignOutRedirectURI000072), "apply 000072 on %s", dbType())
	assertAdminConsoleRows000072(t, h, consoleID, otherID, moved, signOut, "after apply")

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeAdminConsoleSignOutRedirectURI000072), "roll back to 000071 on %s", dbType())
	assertAdminConsoleRows000072(t, h, consoleID, otherID, unmoved, map[int64][]string{}, "after the down migration")

	require.NoErrorf(t, h.Migrator.Migrate(ctx, adminConsoleSignOutRedirectURI000072), "re-apply 000072 on %s", dbType())
	assertAdminConsoleRows000072(t, h, consoleID, otherID, moved, signOut, "after a down/up round trip")
}

// assertAdminConsoleRows000072 holds both clients' redirect URIs and sign-out redirect URIs to the
// lists given, by client id, in any order. A client missing from a map has no rows in that table.
func assertAdminConsoleRows000072(t *testing.T, h *isolatedDB, consoleID, otherID int64,
	redirectURIs, signOutRedirectURIs map[int64][]string, when string) {
	t.Helper()
	ctx := context.Background()
	for _, clientID := range []int64{consoleID, otherID} {
		gotRedirect, err := h.DB.GetRedirectURIsByClientID(ctx, nil, clientID)
		require.NoError(t, err)
		uris := []string{}
		for _, row := range gotRedirect {
			uris = append(uris, row.URI)
		}
		assert.ElementsMatchf(t, append([]string{}, redirectURIs[clientID]...), uris,
			"client %d's redirect URIs %s on %s", clientID, when, dbType())

		gotSignOut, err := h.DB.GetPostLogoutRedirectURIsByClientID(ctx, nil, clientID)
		require.NoError(t, err)
		uris = []string{}
		for _, row := range gotSignOut {
			uris = append(uris, row.URI)
		}
		assert.ElementsMatchf(t, append([]string{}, signOutRedirectURIs[clientID]...), uris,
			"client %d's sign-out redirect URIs %s on %s", clientID, when, dbType())
	}
}
