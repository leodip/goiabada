package datatests

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestClientTrustedFirstParty_RoundTrips holds the Trusted First-Party switch to what CreateClient
// wrote, through every reader of a client row, defaulting to false (#1278).
func TestClientTrustedFirstParty_RoundTrips(t *testing.T) {
	ctx := context.Background()

	trusted := createTrustedFirstPartyTestClient(t, true)
	notTrusted := createTrustedFirstPartyTestClient(t, false)
	unspecified := &record.Client{ClientIdentifier: "tfp_unset_" + fake.LetterN(6), Description: "TFP test client"}
	require.NoError(t, database.CreateClient(ctx, nil, unspecified))

	want := map[int64]bool{trusted.ID: true, notTrusted.ID: false, unspecified.ID: false}

	for id, w := range want {
		byID, err := database.GetClientByID(ctx, nil, id)
		require.NoError(t, err)
		require.NotNil(t, byID)
		assert.Equalf(t, w, byID.TrustedFirstParty, "GetClientByID(%d)", id)

		byIdentifier, err := database.GetClientByClientIdentifier(ctx, nil, byID.ClientIdentifier)
		require.NoError(t, err)
		require.NotNil(t, byIdentifier)
		assert.Equalf(t, w, byIdentifier.TrustedFirstParty, "GetClientByClientIdentifier(%q)", byID.ClientIdentifier)
	}

	byIDs, err := database.GetClientsByIDs(ctx, nil, []int64{trusted.ID, notTrusted.ID, unspecified.ID})
	require.NoError(t, err)
	require.Len(t, byIDs, 3)
	for _, c := range byIDs {
		assert.Equalf(t, want[c.ID], c.TrustedFirstParty, "GetClientsByIDs, client %d", c.ID)
	}

	all, err := database.GetAllClients(ctx, nil)
	require.NoError(t, err)
	seen := 0
	for _, c := range all {
		if w, ok := want[c.ID]; ok {
			seen++
			assert.Equalf(t, w, c.TrustedFirstParty, "GetAllClients, client %d", c.ID)
		}
	}
	assert.Equal(t, 3, seen, "GetAllClients must answer the three clients this test created")
}

// TestUpdateClient_LeavesTrustedFirstPartyAlone holds UpdateClient to never writing
// trusted_first_party (dont-update, #1278).
func TestUpdateClient_LeavesTrustedFirstPartyAlone(t *testing.T) {
	ctx := context.Background()

	for _, stored := range []bool{true, false} {
		client := createTrustedFirstPartyTestClient(t, stored)

		client.TrustedFirstParty = !stored
		client.Description = "rewritten_" + fake.LetterN(6)
		require.NoError(t, database.UpdateClient(ctx, nil, client))

		got, err := database.GetClientByID(ctx, nil, client.ID)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equalf(t, stored, got.TrustedFirstParty,
			"UpdateClient must not write trusted_first_party: stored %v, the save carried %v", stored, !stored)
		assert.Equal(t, client.Description, got.Description)
	}
}

// TestSetClientTrustedFirstParty_SwitchesTheOneClient holds SetClientTrustedFirstParty to
// switching trusted_first_party on the named client alone (#1278).
func TestSetClientTrustedFirstParty_SwitchesTheOneClient(t *testing.T) {
	ctx := context.Background()

	target := createTrustedFirstPartyTestClient(t, false)
	bystander := createTrustedFirstPartyTestClient(t, false)
	trustedBystander := createTrustedFirstPartyTestClient(t, true)

	for _, trusted := range []bool{true, false, false, true} {
		require.NoError(t, database.SetClientTrustedFirstParty(ctx, nil, target.ID, trusted))

		got, err := database.GetClientByID(ctx, nil, target.ID)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equalf(t, trusted, got.TrustedFirstParty, "the target after switching to %v", trusted)
		assert.Equal(t, target.ClientIdentifier, got.ClientIdentifier)
		assert.Equal(t, target.Description, got.Description)

		for want, other := range map[bool]*record.Client{false: bystander, true: trustedBystander} {
			stored, err := database.GetClientByID(ctx, nil, other.ID)
			require.NoError(t, err)
			assert.Equalf(t, want, stored.TrustedFirstParty, "client %d is not the one switched", other.ID)
		}
	}
}

func createTrustedFirstPartyTestClient(t *testing.T, trusted bool) *record.Client {
	t.Helper()
	client := &record.Client{
		ClientIdentifier:  "tfp_" + fake.LetterN(8),
		Description:       "Trusted First-Party test client",
		TrustedFirstParty: trusted,
	}
	require.NoError(t, database.CreateClient(context.Background(), nil, client))
	return client
}
