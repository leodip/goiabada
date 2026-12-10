package datatests

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000089 sits between. Literals: nothing in production code names this
// number.
const (
	beforeBrands000089 = 88
	brands000089       = 89
)

// uiThemes000089 is what settings.ui_theme can hold when 000089 runs, with the appearance the
// default brand it creates gets. Light and dark map to themselves and anything else to automatic,
// compared exactly (#810 decision 5).
var uiThemes000089 = []struct{ name, stored, appearance string }{
	{"light", "light", "light"},
	{"dark", "dark", "dark"},
	{"empty", "", "auto"},
	{"unknown", "not-a-theme", "auto"},
	{"mixed_case", "Dark", "auto"},
	{"trailing_space", "dark ", "auto"},
}

// TestMigration000089_Brands exercises the migration that stores brands and points the settings row
// at the default one (#810 decisions 1, 2 and 5), against a REAL engine of the configured dialect
// (see migration_testdb_helper_test.go).
//
// The properties:
//
//  1. Before 000089 there is no brands table and no settings.default_brand_id.
//  2. An installation that had a theme gets one brand, named Default, on Blueberry, whose
//     appearance is the stored light or dark, and automatic for anything else; the settings row
//     points at it; and ui_theme is left as it was, for the previous release still reading it.
//  3. A new installation, migrated before its first start, has no settings row and gets no brand:
//     the seed writes it.
//  4. The brand's name is unique, the pointer is nullable, and the foreign key refuses deleting the
//     brand it names.
//  5. A settings save the previous release makes during a rolling upgrade, naming neither the
//     pointer nor the brands, leaves both as they are.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000089_Brands
func TestMigration000089_Brands(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// 1 and 3. Absent before 000089, and a new installation with no settings row gets no brand.
	t.Run("empty", func(t *testing.T) {
		t.Parallel()
		h := newIsolatedDB(t)
		require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrands000089), "migrate to 000088 on %s", dbType())
		assertNoBrandsTable000089(t, h)

		require.NoErrorf(t, h.Migrator.Migrate(ctx, brands000089), "apply 000089 on an empty database on %s", dbType())
		assertBrandsTable000089(t, h, "on a new installation")
		assert.Equalf(t, 0, count000062(t, h, "brands"), "3. a new installation gets no brand from the migration on %s", dbType())
	})

	// 2. Each stored ui_theme maps to the expected default brand appearance, on its own database
	// seeded directly at 000088 via SQL (#510).
	for _, c := range uiThemes000089 {
		t.Run("theme_"+c.name, func(t *testing.T) {
			t.Parallel()
			h := newIsolatedDB(t)
			require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrands000089), "migrate to 000088 on %s", dbType())
			require.Equal(t, int64(1), seedSettings(t, h), "the first settings row must be id 1, which 000089 reads")
			setUITheme000089(t, h, c.stored)

			require.NoErrorf(t, h.Migrator.Migrate(ctx, brands000089), "apply 000089 on %s", dbType())
			require.Equalf(t, 1, count000062(t, h, "brands"), "2. one brand for a stored %q on %s", c.stored, dbType())
			def := defaultBrand000089(t, h)
			require.NotNilf(t, def, "2. the settings row points at the brand for a stored %q on %s", c.stored, dbType())
			assert.Equalf(t, "Default", def.Name, "2. the brand's name for a stored %q", c.stored)
			assert.Equalf(t, record.BrandAppearance(c.appearance), def.Appearance, "2. a stored %q becomes %q on %s",
				c.stored, c.appearance, dbType())
			assert.Equalf(t, "blueberry", def.Theme, "2. the brand's theme for a stored %q", c.stored)
			assert.Truef(t, def.CreatedAt.Valid && def.UpdatedAt.Valid, "2. the brand's timestamps are stamped on %s", dbType())
			assert.Equalf(t, c.stored, uiThemeOf000089(t, h), "2. ui_theme keeps %q on %s", c.stored, dbType())

			if c.name != "light" {
				return
			}

			// 4 and 5. Checked once with settings present.
			assertBrandsTable000089(t, h, "after apply with settings")
			_, err := h.SQL.Exec(fmt.Sprintf("UPDATE brands SET appearance = 'dark' WHERE id = %d", def.ID))
			require.NoErrorf(t, err, "edit the default brand's appearance on %s", dbType())

			_, err = h.SQL.Exec("INSERT INTO brands (name, appearance, theme) VALUES ('Default', 'auto', 'plum')")
			require.Errorf(t, err, "4. a second brand named Default on %s", dbType())
			_, err = h.SQL.Exec(fmt.Sprintf("DELETE FROM brands WHERE id = %d", def.ID))
			require.Errorf(t, err, "4. the foreign key refuses deleting the default brand on %s", dbType())

			_, err = h.SQL.Exec("UPDATE settings SET app_name = 'Previous release', ui_theme = 'light' WHERE id = 1")
			require.NoErrorf(t, err, "save the settings as the previous release does on %s", dbType())
			after := defaultBrand000089(t, h)
			require.NotNil(t, after, "5. the previous release's save leaves the pointer")
			assert.Equal(t, def.ID, after.ID)
			assert.Equal(t, record.BrandAppearance("dark"), after.Appearance, "5. and the brand")
		})
	}
}

// assertBrandsTable000089 holds the declared shape the data layer and the API lean on.
func assertBrandsTable000089(t *testing.T, h *isolatedDB, phase string) {
	t.Helper()
	brands := dumpTable(t, h, "brands")
	for _, name := range []string{"name", "appearance", "theme"} {
		assert.Falsef(t, brands.column(t, name).Nullable, "[%s] brands.%s is NOT NULL on %s", phase, name, dbType())
	}
	byName := brands.index("idx_brands_name")
	require.Truef(t, byName.Exists, "[%s] the name's unique index on %s; indexes read: %v", phase, dbType(), brands.Indexes)
	assert.Truef(t, byName.Unique, "[%s] a name belongs to one brand on %s", phase, dbType())
	assert.Equalf(t, []string{"name"}, byName.Columns, "[%s] over the name alone on %s", phase, dbType())

	settings := dumpTable(t, h, "settings")
	assert.Truef(t, settings.column(t, "default_brand_id").Nullable,
		"[%s] settings.default_brand_id is nullable, as SQLite needs to add it, on %s", phase, dbType())
	fk := settings.foreignKey(t, "default_brand_id")
	assert.Equalf(t, "brands", fk.RefTable, "[%s] the pointer references brands on %s", phase, dbType())
	assert.Equalf(t, "id", fk.RefColumn, "[%s] by id on %s", phase, dbType())
	_, kept := columnNames000046(settings)["ui_theme"]
	assert.Truef(t, kept, "[%s] ui_theme stays for the previous release on %s", phase, dbType())
}

func assertNoBrandsTable000089(t *testing.T, h *isolatedDB) {
	t.Helper()
	assert.NotContainsf(t, listTables(t, h), "brands", "there is no brands table at 000088 on %s", dbType())
	_, exists := columnNames000046(dumpTable(t, h, "settings"))["default_brand_id"]
	assert.Falsef(t, exists, "settings.default_brand_id must not exist at 000088 on %s", dbType())
}

// setUITheme000089 writes settings row 1's ui_theme with raw SQL, as the previous release stored it.
// The values are ASCII and test-controlled.
func setUITheme000089(t *testing.T, h *isolatedDB, theme string) {
	t.Helper()
	_, err := h.SQL.Exec(fmt.Sprintf("UPDATE settings SET ui_theme = '%s' WHERE id = 1", theme))
	require.NoErrorf(t, err, "store ui_theme %q on %s", theme, dbType())
}

func uiThemeOf000089(t *testing.T, h *isolatedDB) string {
	t.Helper()
	var theme string
	require.NoErrorf(t, h.SQL.QueryRow("SELECT ui_theme FROM settings WHERE id = 1").Scan(&theme),
		"read settings.ui_theme on %s", dbType())
	return theme
}

// defaultBrand000089 reads the brand the settings row points at with raw SQL, naming only the
// columns 000089 creates: the data layer's read names the columns of later migrations too, and
// this test runs below them. It answers nil when the pointer joins to no brand.
func defaultBrand000089(t *testing.T, h *isolatedDB) *record.Brand {
	t.Helper()
	var brand record.Brand
	err := h.SQL.QueryRow("SELECT brands.id, brands.created_at, brands.updated_at, brands.name, brands.appearance, brands.theme "+
		"FROM brands INNER JOIN settings ON settings.default_brand_id = brands.id WHERE settings.id = 1").
		Scan(&brand.ID, &brand.CreatedAt, &brand.UpdatedAt, &brand.Name, &brand.Appearance, &brand.Theme)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	require.NoErrorf(t, err, "read the default brand on %s", dbType())
	return &brand
}
