package datatests

import (
	"context"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// GetBrandByIDForUpdate is the locking read of a brand that an update below authserver:manage
// decides on: it answers the brand as last committed, even after an earlier read in the same
// transaction fixed MySQL's snapshot, and it takes the row until the transaction ends (#946
// decision 1). Each engine has its own locking clause, so each is shown here on the engine it runs
// on.

// The read's contract: the brand GetBrandByID answers, nothing for a brand that is not there, and
// a refusal without a transaction, where the row would be released before the caller decides.
func TestGetBrandByIDForUpdate(t *testing.T) {
	ctx := context.Background()
	brand := createTestBrand(t, "auto", "blueberry")
	brand.FooterLinks = record.BrandFooterLinks{{URL: "https://acme.example/privacy", Label: "Privacy"}}
	brand.SupportEmail = "help@acme.example"
	brand.CustomCSS = ".auth-card { color: red; }"
	require.NoError(t, database.UpdateBrand(ctx, nil, brand))

	plain, err := database.GetBrandByID(ctx, nil, brand.ID)
	require.NoError(t, err)

	tx := beginTx(t)
	locked, err := database.GetBrandByIDForUpdate(ctx, tx, brand.ID)
	require.NoError(t, err)
	assert.Equal(t, plain, locked, "the same brand GetBrandByID reads")
	// Ended before the cases below open their own: SQLite's pool has one connection.
	require.NoError(t, database.RollbackTransaction(ctx, tx))

	t.Run("a brand that is not there is nil", func(t *testing.T) {
		tx := beginTx(t)
		missing, err := database.GetBrandByIDForUpdate(ctx, tx, brand.ID+1_000_000)
		require.NoError(t, err)
		assert.Nil(t, missing)
	})

	t.Run("without a transaction the statement would autocommit and release the row", func(t *testing.T) {
		_, err := database.GetBrandByIDForUpdate(ctx, nil, brand.ID)
		require.Error(t, err)
	})
}

// A change committed on another connection after the transaction's first read is what the locking
// read answers. On MySQL the plain read beside it still answers the snapshot that first read fixed,
// which is the reason the locking read exists; the other engines read each statement afresh.
func TestGetBrandByIDForUpdate_ReadsWhatCommittedAfterAnEarlierRead(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	brand := createTestBrand(t, "auto", "blueberry")

	tx := beginTx(t)
	_, err := database.GetBrandByID(ctx, tx, brand.ID)
	require.NoError(t, err)

	changed, err := other.GetBrandByID(ctx, nil, brand.ID)
	require.NoError(t, err)
	require.NotNil(t, changed)
	changed.CustomCSS = ".auth-card { border-width: 3px; }"
	require.NoError(t, other.UpdateBrand(ctx, nil, changed))

	locked, err := database.GetBrandByIDForUpdate(ctx, tx, brand.ID)
	require.NoError(t, err)
	require.NotNil(t, locked)
	assert.Equal(t, changed.CustomCSS, locked.CustomCSS, "the locking read answers the change committed after the first read")

	plain, err := database.GetBrandByID(ctx, tx, brand.ID)
	require.NoError(t, err)
	require.NotNil(t, plain)
	if dbType() == data.MySQL {
		assert.Empty(t, plain.CustomCSS, "on MySQL a plain read answers the snapshot the first read fixed")
	} else {
		assert.Equal(t, changed.CustomCSS, plain.CustomCSS, "elsewhere a plain read answers what committed too")
	}
}

// The read holds the row until its transaction ends: an update of the brand's row on another
// connection waits for it until the holder commits.
func TestGetBrandByIDForUpdate_HoldsTheRowUntilTheTransactionEnds(t *testing.T) {
	skipWhereTransactionsCannotOverlap(t)
	ctx := context.Background()
	other := secondDatabase(t)
	brand := createTestBrand(t, "auto", "blueberry")

	holder := beginTx(t)
	_, err := database.GetBrandByIDForUpdate(ctx, holder, brand.ID)
	require.NoError(t, err)

	writer := goBlocked(t, "a brand update", holder, func(reached func()) error {
		tx, err := other.BeginTransaction(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = other.RollbackTransaction(ctx, tx) }()
		edit := *brand
		edit.CustomCSS = ".auth-card { color: blue; }"
		reached()
		if err := other.UpdateBrand(ctx, tx, &edit); err != nil {
			return err
		}
		return other.CommitTransaction(ctx, tx)
	})
	writer.requireBlocked(t)
	writer.requireStillWaiting(t)

	require.NoError(t, database.CommitTransaction(ctx, holder))
	require.NoError(t, writer.await(t), "the update goes through once the holder commits")
}
