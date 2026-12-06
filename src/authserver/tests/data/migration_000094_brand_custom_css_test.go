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
//  4. Rolling back 000094 before walking to head (with a brand's CSS set) keeps every brand, and
//     the brand comes back with none once 000094 re-applies on the way to head. That the down
//     restores the catalog shape is held by TestMigrationChain_EveryDownRestoresTheCatalog.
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
	assertNoCSSSQL000094 := func(phase string) {
		t.Helper()
		for _, p := range predating {
			var empty int
			require.NoError(t, h.SQL.QueryRow(fmt.Sprintf(
				"SELECT COUNT(*) FROM brands WHERE id = %d AND custom_css = ''", p.id)).Scan(&empty))
			assert.Equalf(t, 1, empty, "[%s] 3. %q has no custom CSS on %s", phase, p.name, dbType())
		}
	}
	assertNoCSSSQL000094("after apply")

	// 4. Roll back 000094 -> 000093 before walking to head, with a brand's CSS set so the down
	// drops a populated column and keeps every brand.
	night := predating[1].id
	_, err := h.SQL.Exec(fmt.Sprintf(`UPDATE brands SET custom_css = '.auth-card { border-width: 3px; }' WHERE id = %d`, night))
	require.NoErrorf(t, err, "set a brand's custom CSS on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandCustomCSS000094), "roll back 000094 on %s", dbType())
	assert.Equalf(t, len(predating), count000062(t, h, "brands"), "4. the down keeps every brand on %s", dbType())

	// Walk to head once: re-applies 000094 and lets the ORM read every brand back.
	if upErr := h.Migrator.Up(ctx); upErr != nil && !errors.Is(upErr, migrator.ErrNoChange) {
		require.NoErrorf(t, upErr, "migrate to head on %s", dbType())
	}
	assertNoCSSSQL000094("after down/up to head")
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
