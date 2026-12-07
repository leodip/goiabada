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
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The two versions migration 000091 sits between. Literals: nothing in production code names this
// number.
const (
	beforeBrandKit000091 = 90
	brandKit000091       = 91
)

// brandKitChoices000091 are the four columns 000091 adds to brands for a brand's choices.
var brandKitChoices000091 = []string{"corners", "font", "background_fit", "hide_app_name"}

// brandKitSlots000091 are the six slot columns 000091 adds to brands, each with its index.
var brandKitSlots000091 = []string{
	"logo_asset_id", "dark_logo_asset_id", "favicon_asset_id",
	"background_asset_id", "regular_font_asset_id", "bold_font_asset_id",
}

// TestMigration000091_BrandKit exercises the migration that stores the brand kit (#813 decision 2),
// against a real engine of the configured dialect.
//
//  1. At 000090 there is no brand_assets table and brands has none of the kit's columns.
//  2. Once 000091 has run, brand_assets holds each asset's kind, content type, fingerprint, pixel
//     size, bytes and creation time, all required, with an index over the creation time for the
//     sweep; brands gains the four choices, required, and six nullable slots, each a foreign key
//     to brand_assets(id) with no cascade and an index of its own, and nothing else of brands
//     moves.
//  3. Every brand that predates the kit is drawn as it was: rounded, System UI, cover, the app
//     name shown, every slot empty. Its name, appearance and theme are kept.
//  4. A fresh installation, migrated with no brand, has no asset.
//  5. The foreign keys refuse deleting an asset a slot names, and a slot naming no asset.
//  6. Rolling back 000091 before walking to head (with a slot filled) keeps every brand, and the
//     predating brands read with the defaults and empty slots through the data layer once 000091
//     re-applies on the way to head. That the down restores the catalog shape and drops
//     brand_assets is held by TestMigrationChain_EveryDownRestoresTheCatalog.
//
// Run per dialect via: ./run-tests.sh --type data --db <sqlite|mysql|postgres|mssql>
//
//	--run TestMigration000091_BrandKit
func TestMigration000091_BrandKit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	h := newIsolatedDB(t)

	// 1. Migrate straight to 000090 rather than walking to head and rolling back (#510).
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandKit000091), "migrate to 000090 on %s", dbType())
	before := dumpTable(t, h, "brands")
	assertNoBrandKit000091(t, h)

	// 4. Fresh installation: applying 000091 with no pre-existing brand leaves brand_assets empty.
	require.NoErrorf(t, h.Migrator.Migrate(ctx, brandKit000091), "apply 000091 with no brands on %s", dbType())
	assert.Equalf(t, 0, count000062(t, h, "brand_assets"), "4. a new installation has no asset on %s", dbType())
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandKit000091), "step back to 000090 before seeding brands on %s", dbType())

	// Brands that predate the kit, inserted in SQL because the data layer at head names its columns.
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

	require.NoErrorf(t, h.Migrator.Migrate(ctx, brandKit000091), "apply 000091 on %s", dbType())
	// 2.
	assertBrandKitShape000091(t, h, before)
	assert.Equalf(t, 0, count000062(t, h, "brand_assets"), "2. migrating adds no asset on %s", dbType())

	// 3 (SQL at 000091).
	for _, p := range predating {
		var corners, font, backgroundFit string
		var hideAppName bool
		var slots [6]sql.NullInt64
		require.NoError(t, h.SQL.QueryRow(fmt.Sprintf(
			"SELECT corners, font, background_fit, hide_app_name, "+
				"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id "+
				"FROM brands WHERE id = %d", p.id)).
			Scan(&corners, &font, &backgroundFit, &hideAppName,
				&slots[0], &slots[1], &slots[2], &slots[3], &slots[4], &slots[5]))
		assert.Equalf(t, "rounded", corners, "3. %q is rounded on %s", p.name, dbType())
		assert.Equalf(t, "system-ui", font, "3. %q is on System UI on %s", p.name, dbType())
		assert.Equalf(t, "cover", backgroundFit, "3. %q fits cover on %s", p.name, dbType())
		assert.Falsef(t, hideAppName, "3. %q shows the app name on %s", p.name, dbType())
		for _, s := range slots {
			assert.Equalf(t, sql.NullInt64{}, s, "3. every slot of %q is empty on %s", p.name, dbType())
		}
	}

	// 5.
	logo := createTestBrandAsset(t, h.DB, record.BrandAssetKindLogo)
	night := predating[1].id
	for _, column := range brandKitSlots000091 {
		_, err := h.SQL.Exec(fmt.Sprintf("UPDATE brands SET %s = %d WHERE id = %d", column, logo.ID, night))
		require.NoErrorf(t, err, "5. a slot %s naming a stored asset on %s", column, dbType())
		_, err = h.SQL.Exec(fmt.Sprintf("DELETE FROM brand_assets WHERE id = %d", logo.ID))
		require.Errorf(t, err, "5. the foreign key on %s refuses deleting the asset it names on %s", column, dbType())
		_, err = h.SQL.Exec(fmt.Sprintf("UPDATE brands SET %s = NULL WHERE id = %d", column, night))
		require.NoError(t, err)

		_, err = h.SQL.Exec(fmt.Sprintf("UPDATE brands SET %s = %d WHERE id = %d", column, logo.ID+1_000, night))
		require.Errorf(t, err, "5. the foreign key on %s refuses a slot naming no asset on %s", column, dbType())
	}

	// 6. Roll back 000091 -> 000090 before walking to head, with a slot filled so the down drops a
	// populated FK column and keeps every brand.
	_, err := h.SQL.Exec(fmt.Sprintf("UPDATE brands SET logo_asset_id = %d WHERE id = %d", logo.ID, night))
	require.NoError(t, err)
	require.NoErrorf(t, h.Migrator.Migrate(ctx, beforeBrandKit000091), "roll back 000091 on %s", dbType())
	assert.Equalf(t, len(predating), count000062(t, h, "brands"), "6. the down keeps every brand on %s", dbType())

	// Walk to head once: re-applies 000091 and lets the ORM read every brand's defaults.
	if upErr := h.Migrator.Up(ctx); upErr != nil && !errors.Is(upErr, migrator.ErrNoChange) {
		require.NoErrorf(t, upErr, "migrate to head on %s", dbType())
	}
	for _, p := range predating {
		brand, readErr := h.DB.GetBrandByID(ctx, nil, p.id)
		require.NoError(t, readErr)
		require.NotNilf(t, brand, "the brand %q is kept on %s", p.name, dbType())
		assert.Equal(t, p.name, brand.Name, "its name")
		assert.Equal(t, record.BrandAppearance(p.appearance), brand.Appearance, "its appearance")
		assert.Equal(t, p.theme, brand.Theme, "its theme")
		assert.Equalf(t, record.BrandCorners("rounded"), brand.Corners, "3. %q is rounded on %s", p.name, dbType())
		assert.Equalf(t, record.BrandFont("system-ui"), brand.Font, "3. %q is on System UI on %s", p.name, dbType())
		assert.Equalf(t, record.BrandBackgroundFit("cover"), brand.BackgroundFit, "3. %q fits cover on %s", p.name, dbType())
		assert.Falsef(t, brand.HideAppName, "3. %q shows the app name on %s", p.name, dbType())
		for _, s := range []sql.NullInt64{brand.LogoAssetID, brand.DarkLogoAssetID, brand.FaviconAssetID,
			brand.BackgroundAssetID, brand.RegularFontAssetID, brand.BoldFontAssetID} {
			assert.Equalf(t, sql.NullInt64{}, s, "3. every slot of %q is empty on %s", p.name, dbType())
		}
	}
}

// insertBrand000091 writes a brand as 000090 stores it and answers its id. The values are ASCII
// and test-controlled.
func insertBrand000091(t *testing.T, h *isolatedDB, name, appearance, theme string) int64 {
	t.Helper()
	_, err := h.SQL.Exec(fmt.Sprintf("INSERT INTO brands (name, appearance, theme) VALUES ('%s', '%s', '%s')",
		name, appearance, theme))
	require.NoErrorf(t, err, "insert the brand %q at 000090 on %s", name, dbType())
	var id int64
	require.NoError(t, h.SQL.QueryRow(fmt.Sprintf("SELECT id FROM brands WHERE name = '%s'", name)).Scan(&id))
	return id
}

// assertBrandKitShape000091 holds brand_assets and brands to the shape 000091 declares, and holds
// brands to before plus the added columns, their foreign keys and their indexes, and nothing else.
func assertBrandKitShape000091(t *testing.T, h *isolatedDB, before tableShape) {
	t.Helper()
	assets := dumpTable(t, h, "brand_assets")
	for _, name := range []string{"created_at", "kind", "content_type", "fingerprint", "width", "height", "content"} {
		assert.Falsef(t, assets.column(t, name).Nullable, "brand_assets.%s is NOT NULL on %s", name, dbType())
	}
	_, hasUpdatedAt := columnNames000046(assets)["updated_at"]
	assert.Falsef(t, hasUpdatedAt, "an asset never changes, so it has no updated_at, on %s", dbType())
	byCreation := assets.index("idx_brand_assets_created_at")
	require.Truef(t, byCreation.Exists, "the sweep's index on %s; indexes read: %v", dbType(), assets.Indexes)
	assert.Equalf(t, []string{"created_at"}, byCreation.Columns, "over created_at alone on %s", dbType())

	brands := dumpTable(t, h, "brands")
	for _, name := range brandKitChoices000091 {
		column := brands.column(t, name)
		assert.Falsef(t, column.Nullable, "brands.%s is NOT NULL on %s", name, dbType())
		assert.Truef(t, column.HasDefault, "brands.%s has the default existing brands take on %s", name, dbType())
	}
	assetID := assets.column(t, "id")
	for _, name := range brandKitSlots000091 {
		column := brands.column(t, name)
		assert.Truef(t, column.Nullable, "brands.%s is nullable: NULL is an empty slot, on %s", name, dbType())
		assert.Falsef(t, column.HasDefault, "brands.%s has no default on %s", name, dbType())
		assert.Equalf(t, assetID.Type, column.Type, "brands.%s has brand_assets.id's type on %s", name, dbType())

		fk := brands.foreignKey(t, name)
		assert.Equalf(t, "brand_assets", fk.RefTable, "brands.%s references brand_assets on %s", name, dbType())
		assert.Equalf(t, "id", fk.RefColumn, "by id on %s", dbType())
		assert.Containsf(t, []string{"NO ACTION", "RESTRICT"}, fk.OnDelete,
			"brands.%s has no cascade: only the sweep deletes an asset, and never one a slot names, on %s",
			name, dbType())

		index := brands.index("idx_brands_" + name)
		require.Truef(t, index.Exists, "the index over brands.%s on %s; indexes read: %v", name, dbType(), brands.Indexes)
		assert.Falsef(t, index.Unique, "brands may share an asset on %s", dbType())
		assert.Equalf(t, []string{name}, index.Columns, "over %s alone on %s", name, dbType())
	}

	added := append(slices.Clone(brandKitChoices000091), brandKitSlots000091...)
	withoutAdded := brands
	withoutAdded.Columns = slices.DeleteFunc(slices.Clone(brands.Columns),
		func(c schemadump.ColumnShape) bool { return slices.Contains(added, c.Name) })
	withoutAdded.Indexes = slices.DeleteFunc(slices.Clone(brands.Indexes),
		func(i schemadump.IndexShape) bool {
			return slices.ContainsFunc(brandKitSlots000091, func(s string) bool { return i.Name == "idx_brands_"+s })
		})
	withoutAdded.ForeignKeys = slices.DeleteFunc(slices.Clone(brands.ForeignKeys),
		func(f schemadump.ForeignKeyShape) bool { return slices.Contains(brandKitSlots000091, f.Column) })
	if len(withoutAdded.ForeignKeys) == 0 && before.ForeignKeys == nil {
		// brands had no foreign key before, which the dump reads as none at all.
		withoutAdded.ForeignKeys = nil
	}
	assert.Equalf(t, before, withoutAdded,
		"000091 must add the kit's columns, foreign keys and indexes and touch nothing else of brands on %s",
		dbType())
}

func assertNoBrandKit000091(t *testing.T, h *isolatedDB) {
	t.Helper()
	assert.NotContainsf(t, listTables(t, h), "brand_assets", "there is no brand_assets table at 000090 on %s", dbType())
	columns := columnNames000046(dumpTable(t, h, "brands"))
	for _, name := range append(slices.Clone(brandKitChoices000091), brandKitSlots000091...) {
		_, exists := columns[name]
		assert.Falsef(t, exists, "brands.%s must not exist at 000090 on %s", name, dbType())
	}
}
