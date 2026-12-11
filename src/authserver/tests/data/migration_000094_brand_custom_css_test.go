package datatests

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/migrator"
	"github.com/leodip/goiabada/authserver/internal/data/schemadump"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000094 sits between. Literals: nothing in production code names this
// number.
const (
	beforeBrandCustomCSS000094 = 93
	brandCustomCSS000094       = 94
)

// TestMigration000094_BrandCustomCSS exercises the migration that stores a brand's custom CSS
// (#816), against a real engine of the configured dialect.
//
//  1. At 000093 brands has no custom_css column.
//  2. Once 000094 has run, brands gains custom_css, not nullable, with a default, and nothing else
//     of brands moves.
//  3. Every brand that predates the migration has no custom CSS: the column holds ”.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000094_BrandCustomCSS
func TestMigration000094_BrandCustomCSS(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate straight to 000093 rather than walking to head and rolling back (#510).
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandCustomCSS000094), "migrate to 000093 on %s", dbType())
	before := dumpTable(t, h, "brands")
	assertNoBrandCustomCSS000094(t, h)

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

	require.NoErrorf(t, h.Migrator.Migrate(ctx, brandCustomCSS000094), "apply 000094 on %s", dbType())
	// 2.
	assertBrandCustomCSSShape000094(t, h, before)

	// 3.
	for _, p := range predating {
		var empty int
		require.NoError(t, h.SQL.QueryRow(fmt.Sprintf(
			"SELECT COUNT(*) FROM brands WHERE id = %d AND custom_css = ''", p.id)).Scan(&empty))
		assert.Equalf(t, 1, empty, "3. %q has no custom CSS on %s", p.name, dbType())
	}

	// Walk to head so the ORM can read every brand back.
	if upErr := h.Migrator.Up(ctx); upErr != nil && !migrator.IsNoChange(upErr) {
		require.NoErrorf(t, upErr, "migrate to head on %s", dbType())
	}
	for _, p := range predating {
		brand, readErr := h.DB.GetBrandByID(ctx, nil, p.id)
		require.NoError(t, readErr)
		require.NotNilf(t, brand, "the brand %q is kept on %s", p.name, dbType())
		assert.Equal(t, p.name, brand.Name, "its name")
		assert.Equal(t, p.theme, brand.Theme, "its theme")
		assert.Emptyf(t, brand.CustomCSS, "3. %q reads with no custom CSS on %s", p.name, dbType())
	}
}

// assertBrandCustomCSSShape000094 holds the custom_css column to the shape 000094 declares, and
// holds brands to before plus the column, and nothing else.
func assertBrandCustomCSSShape000094(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()
	brands := dumpTable(t, h, "brands")
	column := brands.column(t, "custom_css")
	assert.Falsef(t, column.Nullable, "brands.custom_css is not nullable, '' for none, on %s", dbType())
	assert.Truef(t, column.HasDefault, "brands.custom_css has a default, '', on %s", dbType())

	withoutAdded := brands
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(brands.Columns),
		func(c schemadump.ColumnShape) bool { return c.Name == "custom_css" })
	assert.Equalf(t, before, withoutAdded,
		"000094 must add the custom_css column and touch nothing else of brands on %s", dbType())
}

func assertNoBrandCustomCSS000094(t *testing.T, h *isolatedDB) {
	t.Helper()
	_, exists := columnNames000046(dumpTable(t, h, "brands"))["custom_css"]
	assert.Falsef(t, exists, "brands.custom_css must not exist at 000093 on %s", dbType())
}
