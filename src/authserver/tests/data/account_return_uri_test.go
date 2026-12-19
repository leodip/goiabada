package datatests

import (
	"context"
	"testing"
	"time"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A client's Account return URIs (#1275): the addresses an authserver-hosted account card may send
// the browser back to, kept in client_account_return_uris apart from redirect_uris and
// post_logout_redirect_uris.

func createTestAccountReturnURI(t *testing.T, clientID int64, uri string) *record.AccountReturnURI {
	t.Helper()
	returnURI := &record.AccountReturnURI{URI: uri, ClientID: clientID}
	require.NoError(t, database.CreateAccountReturnURI(context.Background(), nil, returnURI), "CreateAccountReturnURI")
	return returnURI
}

func storedAccountReturnURIs(t *testing.T, clientID int64) []string {
	t.Helper()
	rows, err := database.GetAccountReturnURIsByClientID(context.Background(), nil, clientID)
	require.NoError(t, err, "GetAccountReturnURIsByClientID")
	uris := []string{}
	for _, row := range rows {
		assert.Equal(t, clientID, row.ClientID, "a client's rows name that client")
		uris = append(uris, row.URI)
	}
	return uris
}

func TestCreateAccountReturnURI(t *testing.T) {
	client := createTestClient(t)

	returnURI := createTestAccountReturnURI(t, client.ID, "https://app.example/settings")
	assert.NotZero(t, returnURI.ID, "the row's id is set")
	require.True(t, returnURI.CreatedAt.Valid, "created_at is set")
	createTestAccountReturnURI(t, client.ID, "com.example.app:/account/done?tab=security")

	assert.ElementsMatch(t, []string{"https://app.example/settings", "com.example.app:/account/done?tab=security"},
		storedAccountReturnURIs(t, client.ID))

	rows, err := database.GetAccountReturnURIsByClientID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	for _, row := range rows {
		if row.URI == "https://app.example/settings" {
			assert.Equal(t, returnURI.ID, row.ID, "the row read back is the row written")
			assert.WithinDuration(t, returnURI.CreatedAt.Time, row.CreatedAt.Time, time.Millisecond, "with its created_at")
		}
	}

	assert.Empty(t, storedAccountReturnURIs(t, createTestClient(t).ID), "another client lists nothing")
}

func TestCreateAccountReturnURI_RefusesAZeroClientID(t *testing.T) {
	err := database.CreateAccountReturnURI(context.Background(), nil,
		&record.AccountReturnURI{URI: "https://app.example/settings", ClientID: 0})
	require.Error(t, err, "an Account return URI of no client is refused")
}

func TestCreateAccountReturnURI_IsSeparateFromRedirectAndSignOutURIs(t *testing.T) {
	client := createTestClient(t)
	createTestAccountReturnURI(t, client.ID, "https://app.example/settings")
	require.NoError(t, database.CreateRedirectURI(context.Background(), nil,
		&record.RedirectURI{URI: "https://app.example/callback", ClientID: client.ID}))
	require.NoError(t, database.CreatePostLogoutRedirectURI(context.Background(), nil,
		&record.PostLogoutRedirectURI{URI: "https://app.example/signed-out", ClientID: client.ID}))

	redirectURIs, err := database.GetRedirectURIsByClientID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	require.Len(t, redirectURIs, 1)
	assert.Equal(t, "https://app.example/callback", redirectURIs[0].URI)

	signOutURIs, err := database.GetPostLogoutRedirectURIsByClientID(context.Background(), nil, client.ID)
	require.NoError(t, err)
	require.Len(t, signOutURIs, 1)
	assert.Equal(t, "https://app.example/signed-out", signOutURIs[0].URI)

	assert.Equal(t, []string{"https://app.example/settings"}, storedAccountReturnURIs(t, client.ID))
}

func TestCreateAccountReturnURI_AURIAtTheBoundRoundTrips(t *testing.T) {
	for _, tc := range redirectURIsAtTheBound(t) {
		t.Run(tc.name, func(t *testing.T) {
			client := createTestClient(t)
			createTestAccountReturnURI(t, client.ID, tc.value)
			assert.Equal(t, []string{tc.value}, storedAccountReturnURIs(t, client.ID),
				"the Account return URI did not round-trip unchanged")
		})
	}
}

func TestDeleteAccountReturnURI(t *testing.T) {
	client := createTestClient(t)
	other := createTestClient(t)
	createTestAccountReturnURI(t, client.ID, "https://app.example/kept")
	removed := createTestAccountReturnURI(t, client.ID, "https://app.example/removed")
	createTestAccountReturnURI(t, other.ID, "https://app.example/removed")

	require.NoError(t, database.DeleteAccountReturnURI(context.Background(), nil, removed.ID))

	assert.Equal(t, []string{"https://app.example/kept"}, storedAccountReturnURIs(t, client.ID), "only that row went")
	assert.Equal(t, []string{"https://app.example/removed"}, storedAccountReturnURIs(t, other.ID),
		"another client's row of the same URI stays")
}

func TestClientLoadAccountReturnURIs(t *testing.T) {
	client := createTestClient(t)
	first := createTestAccountReturnURI(t, client.ID, "https://app.example/one")
	second := createTestAccountReturnURI(t, client.ID, "https://app.example/two")
	createTestAccountReturnURI(t, createTestClient(t).ID, "https://app.example/another-clients")

	require.NoError(t, database.ClientLoadAccountReturnURIs(context.Background(), nil, client))

	ids := []int64{}
	uris := []string{}
	for _, row := range client.AccountReturnURIs {
		ids = append(ids, row.ID)
		uris = append(uris, row.URI)
	}
	assert.ElementsMatch(t, []int64{first.ID, second.ID}, ids, "the client's own rows are loaded")
	assert.ElementsMatch(t, []string{"https://app.example/one", "https://app.example/two"}, uris)
	assert.Empty(t, client.RedirectURIs, "and the redirect URIs are left alone")
	assert.Empty(t, client.PostLogoutRedirectURIs, "and the sign-out redirect URIs are left alone")

	require.NoError(t, database.ClientLoadAccountReturnURIs(context.Background(), nil, nil), "a nil client loads nothing")
}

func TestClientLoadAccountReturnURIs_AnEmptyListLoadsEmpty(t *testing.T) {
	client := createTestClient(t)
	client.AccountReturnURIs = []record.AccountReturnURI{{URI: "https://stale.example/"}}

	require.NoError(t, database.ClientLoadAccountReturnURIs(context.Background(), nil, client))
	assert.Empty(t, client.AccountReturnURIs, "a client with no Account return URIs loads none")
}

func TestAccountReturnURIs_CascadeWithTheirClient(t *testing.T) {
	client := createTestClient(t)
	other := createTestClient(t)
	createTestAccountReturnURI(t, client.ID, "https://app.example/settings")
	createTestAccountReturnURI(t, other.ID, "https://app.example/settings")

	require.NoError(t, database.DeleteClient(context.Background(), nil, client.ID))

	assert.Empty(t, storedAccountReturnURIs(t, client.ID), "client_account_return_uris must cascade from clients")
	assert.Equal(t, []string{"https://app.example/settings"}, storedAccountReturnURIs(t, other.ID),
		"and only the deleted client's rows go")
}
