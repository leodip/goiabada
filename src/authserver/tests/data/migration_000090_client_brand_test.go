package datatests

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000090 sits between. Literals: nothing in production code names this
// number.
const (
	beforeClientBrand000090 = 89
	clientBrand000090       = 90
)

// TestMigration000090_ClientBrand exercises the migration that gives every client a brand of its
// own (#812 decision 1), against a real engine of the configured dialect.
//
//  1. clients.brand_id is absent at 000089, and once 000090 has run it is the only thing about
//     clients that moved: a nullable column with no default, a foreign key to brands(id) with no
//     cascade, and an index over it alone.
//  2. Nothing is backfilled: a client that predates the column has no brand of its own, and is
//     drawn in the default.
//  3. A save the previous release makes during a rolling upgrade, naming no brand_id, leaves it.
//  4. The foreign key refuses deleting a brand a client names, and a brand_id naming no brand.
//  5. Rolling back 000090 -> 000089 and re-applying 000090 keeps a client with an assigned brand
//     and leaves it with NULL brand_id.
//
// That the down migration restores clients to the shape 000089 built and 000090 applies again is
// held by TestMigrationChain_EveryDownRestoresTheCatalog.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000090_ClientBrand
func TestMigration000090_ClientBrand(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// Migrate to 000088, seed settings row 1, and apply 000089 so the default brand exists without
	// walking to head and rolling back (#510).
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrands000089), "migrate to 000088 on %s", dbType())
	require.Equal(t, int64(1), seedSettings(t, h), "the first settings row must be id 1, which 000089 reads")
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeClientBrand000090), "migrate to 000089 on %s", dbType())
	def := defaultBrand000089(t, h)
	require.NotNil(t, def, "000089 must create the default brand")

	before := dumpTable(t, h, "clients")
	_, exists := schemadump.TableShape(before).Column("brand_id")
	require.Falsef(t, exists, "1. clients.brand_id must not exist at 000089 on %s", dbType())

	// A client that predates the column, inserted in SQL because the data layer at head names it.
	existing := "predates_brand_" + fake.LetterN(6)
	insertClientWithoutDPoP000087(t, h, existing)

	require.NoErrorf(t, h.Migrator.Migrate(ctx, clientBrand000090), "apply 000090 on %s", dbType())
	assertClientBrandShape000090(t, h, before)

	// 3. A rolling-upgrade save on a separate client at 000090, leaving existing untouched for
	// step 2's reads at head.
	assignedID := seedClient(t, h, "assigned_brand_"+fake.LetterN(6))
	otherID := insertBrand000091(t, h, "Other", "dark", "plum")
	_, err := h.SQL.Exec(fmt.Sprintf("UPDATE clients SET brand_id = %d WHERE id = %d", otherID, assignedID))
	require.NoErrorf(t, err, "give the client a brand on %s", dbType())
	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE clients SET description = 'Previous release' WHERE id = %d", assignedID))
	require.NoErrorf(t, err, "save the client as the previous release does on %s", dbType())
	assert.Equalf(t, sql.NullInt64{Int64: otherID, Valid: true}, clientBrandIDOf(t, h, assignedID),
		"3. the previous release's save leaves the client's brand on %s", dbType())

	// 4.
	_, err = h.SQL.Exec(fmt.Sprintf("DELETE FROM brands WHERE id = %d", otherID))
	require.Errorf(t, err, "4. the foreign key refuses deleting a brand a client names on %s", dbType())
	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE clients SET brand_id = %d WHERE id = %d", otherID+1_000, assignedID))
	require.Errorf(t, err, "4. the foreign key refuses a brand_id naming no brand on %s", dbType())

	// 5. Roll back 000090 -> 000089 and re-apply 000090 before walking to head: the client with an
	// assigned brand survives rollback and has NULL brand_id after re-applying.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeClientBrand000090), "roll back 000090 on %s", dbType())
	require.NoErrorf(t, h.Migrator.Migrate(ctx, clientBrand000090), "re-apply 000090 on %s", dbType())
	assert.Equalf(t, sql.NullInt64{}, clientBrandIDOf(t, h, assignedID),
		"5. a round trip keeps the client with no brand of its own on %s", dbType())

	// 2. Walk to head once: the data layer's client and brand reads name the columns of later
	// migrations.
	if upErr := h.Migrator.Up(ctx); upErr != nil && !errors.Is(upErr, migrator.ErrNoChange) {
		require.NoErrorf(t, upErr, "migrate to head on %s", dbType())
	}
	predating, err := h.DB.GetClientByClientIdentifier(ctx, nil, existing)
	require.NoError(t, err)
	require.NotNil(t, predating)
	assert.Equalf(t, sql.NullInt64{}, predating.BrandID, "2. a client that predates 000090 has no brand of its own on %s", dbType())
	drawnIn, err := h.DB.GetClientPageBrand(ctx, nil, existing)
	require.NoError(t, err)
	require.NotNilf(t, drawnIn, "2. a client that predates 000090 is drawn in the default on %s", dbType())
	assert.Equal(t, def.ID, drawnIn.ID)
}

// assertClientBrandShape000090 holds clients to the shape 000089 built plus the column, its
// foreign key and its index, and nothing else.
func assertClientBrandShape000090(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()
	after := dumpTable(t, h, "clients")

	column := after.column(t, "brand_id")
	assert.Truef(t, column.Nullable, "clients.brand_id is nullable: NULL follows the default, on %s", dbType())
	assert.Falsef(t, column.HasDefault, "clients.brand_id has no default on %s", dbType())
	idColumn := dumpTable(t, h, "brands").column(t, "id")
	assert.Equalf(t, idColumn.Type, column.Type, "clients.brand_id has brands.id's type on %s", dbType())

	fk := after.foreignKey(t, "brand_id")
	assert.Equalf(t, "brands", fk.RefTable, "clients.brand_id references brands on %s", dbType())
	assert.Equalf(t, "id", fk.RefColumn, "by id on %s", dbType())
	assert.Containsf(t, []string{"NO ACTION", "RESTRICT"}, fk.OnDelete,
		"the foreign key has no cascade: a brand's deletion moves its clients itself, on %s", dbType())

	byBrand := after.index("idx_clients_brand_id")
	require.Truef(t, byBrand.Exists, "the brand's index on %s; indexes read: %v", dbType(), after.Indexes)
	assert.Falsef(t, byBrand.Unique, "many clients share a brand on %s", dbType())
	assert.Equalf(t, []string{"brand_id"}, byBrand.Columns, "over brand_id alone on %s", dbType())

	withoutAdded := after
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(after.Columns),
		func(c schemadump.ColumnShape) bool { return c.Name == "brand_id" })
	withoutAdded.Indexes = slices.DeleteFunc(slices.Clone(after.Indexes),
		func(i schemadump.IndexShape) bool { return i.Name == "idx_clients_brand_id" })
	withoutAdded.ForeignKeys = slices.DeleteFunc(slices.Clone(after.ForeignKeys),
		func(f schemadump.ForeignKeyShape) bool { return f.Column == "brand_id" })
	if len(withoutAdded.ForeignKeys) == 0 && before.ForeignKeys == nil {
		// clients had no foreign key before on this engine, which the dump reads as none at all.
		withoutAdded.ForeignKeys = nil
	}
	assert.Equalf(t, before, withoutAdded,
		"000090 must add the column, its foreign key and its index and touch nothing else of clients on %s",
		dbType())
}
