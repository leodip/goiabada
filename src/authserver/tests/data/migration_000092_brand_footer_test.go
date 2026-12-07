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

// The two versions migration 000092 sits between. Literals: nothing in production code names this
// number.
const (
	beforeBrandFooter000092 = 91
	brandFooter000092       = 92
)

// brandFooterColumns000092 are the four columns 000092 adds to brands: the support contact's three
// values and the footer links, the whole list as JSON text (#814 decision 8).
var brandFooterColumns000092 = []string{"support_email", "support_url", "support_phone", "footer_links"}

// TestMigration000092_BrandFooter exercises the migration that stores a brand's footer links and
// support contact (#814 decision 8), against a real engine of the configured dialect.
//
//  1. At 000091 brands has none of the four columns.
//  2. Once 000092 has run, brands gains support_email, support_url, support_phone and
//     footer_links, each required with a default, and nothing else of brands moves.
//  3. Every brand that predates the migration has an empty contact and no links: each contact
//     value is the empty string and footer_links holds the empty list, [], which the data layer
//     reads as no links. Its name, appearance and theme are kept.
//  4. Rolling back 000092 before walking to head (with a brand's contact and links filled) keeps
//     every brand, and the brand comes back empty once 000092 re-applies on the way to head. That
//     the down restores the catalog shape is held by
//     TestMigrationChain_EveryDownRestoresTheCatalog.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000092_BrandFooter
func TestMigration000092_BrandFooter(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate straight to 000091 rather than walking to head and rolling back (#510).
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandFooter000092), "migrate to 000091 on %s", dbType())
	before := dumpTable(t, h, "brands")
	assertNoBrandFooter000092(t, h)

	// Brands that predate the columns, inserted in SQL because the data layer at head names them.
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

	require.NoErrorf(t, h.Migrator.Migrate(ctx, brandFooter000092), "apply 000092 on %s", dbType())
	// 2.
	assertBrandFooterShape000092(t, h, before)

	// 3.
	assertEmptySQL000092 := func(phase string) {
		t.Helper()
		for _, p := range predating {
			var email, url, phone, links string
			require.NoError(t, h.SQL.QueryRow(fmt.Sprintf(
				"SELECT support_email, support_url, support_phone, footer_links FROM brands WHERE id = %d", p.id)).
				Scan(&email, &url, &phone, &links))
			assert.Emptyf(t, email, "[%s] 3. %q has no support email on %s", phase, p.name, dbType())
			assert.Emptyf(t, url, "[%s] 3. %q has no support page on %s", phase, p.name, dbType())
			assert.Emptyf(t, phone, "[%s] 3. %q has no support phone on %s", phase, p.name, dbType())
			assert.Equalf(t, "[]", links, "[%s] 3. %q stores the empty list of links on %s", phase, p.name, dbType())
		}
	}
	assertEmptySQL000092("after apply")

	// 4. Roll back 000092 -> 000091 before walking to head, with a brand's contact and links
	// filled so the down drops populated columns and keeps every brand.
	night := predating[1].id
	_, err := h.SQL.Exec(fmt.Sprintf("UPDATE brands SET support_email = 'help@example.com', "+
		"support_url = 'https://help.example.com', support_phone = '+5511999990000', "+
		`footer_links = '[{"url":"https://example.com/privacy","label":"Privacy"}]' WHERE id = %d`, night))
	require.NoErrorf(t, err, "fill a brand's contact and links on %s", dbType())

	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandFooter000092), "roll back 000092 on %s", dbType())
	assert.Equalf(t, len(predating), count000062(t, h, "brands"), "4. the down keeps every brand on %s", dbType())

	// Walk to head once: re-applies 000092 and lets the ORM read every brand back.
	if upErr := h.Migrator.Up(ctx); upErr != nil && !errors.Is(upErr, migrator.ErrNoChange) {
		require.NoErrorf(t, upErr, "migrate to head on %s", dbType())
	}
	assertEmptySQL000092("after down/up to head")
	for _, p := range predating {
		brand, readErr := h.DB.GetBrandByID(ctx, nil, p.id)
		require.NoError(t, readErr)
		require.NotNilf(t, brand, "the brand %q is kept on %s", p.name, dbType())
		assert.Equal(t, p.name, brand.Name, "its name")
		assert.Equal(t, p.theme, brand.Theme, "its theme")
		assert.Emptyf(t, brand.SupportEmail, "3. %q reads with no support email on %s", p.name, dbType())
		assert.Emptyf(t, brand.SupportURL, "3. %q reads with no support page on %s", p.name, dbType())
		assert.Emptyf(t, brand.SupportPhone, "3. %q reads with no support phone on %s", p.name, dbType())
		assert.Nilf(t, brand.FooterLinks, "3. %q reads with no links on %s", p.name, dbType())
	}
}

// assertBrandFooterShape000092 holds the four columns to the shape 000092 declares, and holds
// brands to before plus the four columns, and nothing else.
func assertBrandFooterShape000092(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()
	brands := dumpTable(t, h, "brands")
	for _, name := range brandFooterColumns000092 {
		column := brands.column(t, name)
		assert.Falsef(t, column.Nullable, "brands.%s is NOT NULL on %s", name, dbType())
		assert.Truef(t, column.HasDefault, "brands.%s has the default existing brands take on %s", name, dbType())
	}

	withoutAdded := brands
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(brands.Columns),
		func(c schemadump.ColumnShape) bool { return slices.Contains(brandFooterColumns000092, c.Name) })
	assert.Equalf(t, before, withoutAdded,
		"000092 must add the four columns and touch nothing else of brands on %s", dbType())
}

func assertNoBrandFooter000092(t *testing.T, h *isolatedDB) {
	t.Helper()
	columns := columnNames000046(dumpTable(t, h, "brands"))
	for _, name := range brandFooterColumns000092 {
		_, exists := columns[name]
		assert.Falsef(t, exists, "brands.%s must not exist at 000091 on %s", name, dbType())
	}
}
