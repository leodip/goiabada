package datatests

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000093 sits between. Literals: nothing in production code names this
// number.
const (
	beforeBrandPalette000093 = 92
	brandPalette000093       = 93
)

// TestMigration000093_BrandPalette exercises the migration that stores a brand's custom palette
// (#815 decision 3), against a real engine of the configured dialect.
//
//  1. At 000092 brands has no palette column.
//  2. Once 000093 has run, brands gains palette, nullable and with no default, and nothing else of
//     brands moves.
//  3. Every brand that predates the migration keeps its built-in theme and has no palette: the
//     column is NULL, which the data layer reads as no palette.
//  4. Rolling back 000093 before walking to head (with a brand's palette set) keeps every brand,
//     and the brand comes back with none once 000093 re-applies on the way to head. That the down
//     restores the catalog shape is held by TestMigrationChain_EveryDownRestoresTheCatalog.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000093_BrandPalette
func TestMigration000093_BrandPalette(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate straight to 000092 rather than walking to head and rolling back (#510).
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandPalette000093), "migrate to 000092 on %s", dbType())
	before := dumpTable(t, h, "brands")
	assertNoBrandPalette000093(t, h)

	// Brands that predate the column, inserted in SQL because the data layer at head names it.
	predating := []struct {
		name, appearance, theme string
		id                      int64
	}{
		{name: "Default", appearance: "auto", theme: "blueberry"},
		{name: "Night", appearance: "dark", theme: "plum"},
	}
	for i := range predating {
		predating[i].id = insertBrand000091(t, h, predating[i].name, predating[i].appearance, predating[i].theme)
	}

	require.NoErrorf(t, h.Migrator.Migrate(ctx, brandPalette000093), "apply 000093 on %s", dbType())
	// 2.
	assertBrandPaletteShape000093(t, h, before)

	// 3.
	assertNoPaletteSQL000093 := func(phase string) {
		t.Helper()
		for _, p := range predating {
			var nulls int
			require.NoError(t, h.SQL.QueryRow(fmt.Sprintf(
				"SELECT COUNT(*) FROM brands WHERE id = %d AND palette IS NULL", p.id)).Scan(&nulls))
			assert.Equalf(t, 1, nulls, "[%s] 3. %q has a NULL palette on %s", phase, p.name, dbType())
		}
	}
	assertNoPaletteSQL000093("after apply")

	// 4. Roll back 000093 -> 000092 before walking to head, with a brand's palette set so the down
	// drops a populated column and keeps every brand.
	night := predating[1].id
	_, err := h.SQL.Exec(fmt.Sprintf(`UPDATE brands SET theme = 'custom', palette = '{"mode":"basic"}' WHERE id = %d`, night))
	require.NoErrorf(t, err, "set a brand's palette on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandPalette000093), "roll back 000093 on %s", dbType())
	assert.Equalf(t, len(predating), count000062(t, h, "brands"), "4. the down keeps every brand on %s", dbType())

	// The down leaves the theme as it was; put it back so the brand reads as it predated 000093.
	_, err = h.SQL.Exec(fmt.Sprintf("UPDATE brands SET theme = 'plum' WHERE id = %d", night))
	require.NoError(t, err)

	// Walk to head once: re-applies 000093 and lets the ORM read every brand back.
	if upErr := h.Migrator.Up(ctx); upErr != nil && !errors.Is(upErr, migrator.ErrNoChange) {
		require.NoErrorf(t, upErr, "migrate to head on %s", dbType())
	}
	assertNoPaletteSQL000093("after down/up to head")
	for _, p := range predating {
		brand, readErr := h.DB.GetBrandByID(ctx, nil, p.id)
		require.NoError(t, readErr)
		require.NotNilf(t, brand, "the brand %q is kept on %s", p.name, dbType())
		assert.Equal(t, p.name, brand.Name, "its name")
		assert.Equalf(t, p.theme, brand.Theme, "3. %q keeps its built-in theme", p.name)
		assert.Nilf(t, brand.Palette, "3. %q reads with no palette on %s", p.name, dbType())
	}
}

// assertBrandPaletteShape000093 holds the palette column to the shape 000093 declares, and holds
// brands to before plus the column, and nothing else.
func assertBrandPaletteShape000093(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()
	brands := dumpTable(t, h, "brands")
	column := brands.column(t, "palette")
	assert.Truef(t, column.Nullable, "brands.palette is nullable, NULL for a built-in theme, on %s", dbType())
	assert.Falsef(t, column.HasDefault, "brands.palette has no default on %s", dbType())

	withoutAdded := brands
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(brands.Columns),
		func(c schemadump.ColumnShape) bool { return c.Name == "palette" })
	assert.Equalf(t, before, withoutAdded,
		"000093 must add the palette column and touch nothing else of brands on %s", dbType())
}

func assertNoBrandPalette000093(t *testing.T, h *isolatedDB) {
	t.Helper()
	_, exists := columnNames000046(dumpTable(t, h, "brands"))["palette"]
	assert.Falsef(t, exists, "brands.palette must not exist at 000092 on %s", dbType())
}
