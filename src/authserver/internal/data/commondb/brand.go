package commondb

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/leodip/goiabada/authserver/internal/data"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/core/errs"
)

// brandColumns is the brands table as scanBrand reads it.
var brandColumns = columnList{
	sqlite: "id, created_at, updated_at, name, appearance, theme, corners, font, background_fit, hide_app_name, " +
		"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id, " +
		"support_email, support_url, support_phone, footer_links, palette, custom_css",
	mysql: "id, created_at, updated_at, name, appearance, theme, corners, font, background_fit, hide_app_name, " +
		"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id, " +
		"support_email, support_url, support_phone, footer_links, palette, custom_css",
	postgres: "id, created_at, updated_at, name, appearance, theme, corners, font, background_fit, hide_app_name, " +
		"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id, " +
		"support_email, support_url, support_phone, footer_links, palette, custom_css",
	mssql: "id, created_at, updated_at, name, appearance, theme, corners, font, background_fit, hide_app_name, " +
		"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id, " +
		"support_email, support_url, support_phone, footer_links, palette, custom_css",
}

// qualifiedBrandColumns is brandColumns named by table, for the read joining the settings row.
var qualifiedBrandColumns = columnList{
	sqlite: "brands.id, brands.created_at, brands.updated_at, brands.name, brands.appearance, brands.theme, brands.corners, brands.font, brands.background_fit, brands.hide_app_name, " +
		"brands.logo_asset_id, brands.dark_logo_asset_id, brands.favicon_asset_id, brands.background_asset_id, brands.regular_font_asset_id, brands.bold_font_asset_id, " +
		"brands.support_email, brands.support_url, brands.support_phone, brands.footer_links, brands.palette, brands.custom_css",
	mysql: "brands.id, brands.created_at, brands.updated_at, brands.name, brands.appearance, brands.theme, brands.corners, brands.font, brands.background_fit, brands.hide_app_name, " +
		"brands.logo_asset_id, brands.dark_logo_asset_id, brands.favicon_asset_id, brands.background_asset_id, brands.regular_font_asset_id, brands.bold_font_asset_id, " +
		"brands.support_email, brands.support_url, brands.support_phone, brands.footer_links, brands.palette, brands.custom_css",
	postgres: "brands.id, brands.created_at, brands.updated_at, brands.name, brands.appearance, brands.theme, brands.corners, brands.font, brands.background_fit, brands.hide_app_name, " +
		"brands.logo_asset_id, brands.dark_logo_asset_id, brands.favicon_asset_id, brands.background_asset_id, brands.regular_font_asset_id, brands.bold_font_asset_id, " +
		"brands.support_email, brands.support_url, brands.support_phone, brands.footer_links, brands.palette, brands.custom_css",
	mssql: "brands.id, brands.created_at, brands.updated_at, brands.name, brands.appearance, brands.theme, brands.corners, brands.font, brands.background_fit, brands.hide_app_name, " +
		"brands.logo_asset_id, brands.dark_logo_asset_id, brands.favicon_asset_id, brands.background_asset_id, brands.regular_font_asset_id, brands.bold_font_asset_id, " +
		"brands.support_email, brands.support_url, brands.support_phone, brands.footer_links, brands.palette, brands.custom_css",
}

// scanBrand reads one row selected with brandColumns or qualifiedBrandColumns.
//
// The engine cannot check footer_links' shape (#814 decision 8), so a stored value that does not
// parse reads as no links and is logged, and the rest of the brand is read: its pages are drawn
// without footer links rather than not at all. The same holds for palette (#815 decision 3): NULL
// is no palette, and a stored value that is not a complete palette of colors reads as none and is
// logged, so only a palette a stylesheet can draw leaves the data layer.
func scanBrand(ctx context.Context) func(rowScanner, *record.Brand) error {
	return func(row rowScanner, brand *record.Brand) error {
		var footerLinks string
		var storedPalette sql.NullString
		err := row.Scan(
			&brand.ID,
			&brand.CreatedAt,
			&brand.UpdatedAt,
			&brand.Name,
			&brand.Appearance,
			&brand.Theme,
			&brand.Corners,
			&brand.Font,
			&brand.BackgroundFit,
			&brand.HideAppName,
			&brand.LogoAssetID,
			&brand.DarkLogoAssetID,
			&brand.FaviconAssetID,
			&brand.BackgroundAssetID,
			&brand.RegularFontAssetID,
			&brand.BoldFontAssetID,
			&brand.SupportEmail,
			&brand.SupportURL,
			&brand.SupportPhone,
			&footerLinks,
			&storedPalette,
			&brand.CustomCSS,
		)
		if err != nil {
			return err
		}
		links, err := record.ParseBrandFooterLinks(footerLinks)
		if err != nil {
			slog.WarnContext(ctx, "brand footer links do not parse and are read as none",
				"brand_id", brand.ID, "error", err)
		}
		brand.FooterLinks = links
		brand.Palette = nil
		if storedPalette.Valid {
			palette, err := parseBrandPalette(storedPalette.String)
			if err != nil {
				slog.WarnContext(ctx, "brand palette does not parse and is read as none",
					"brand_id", brand.ID, "error", err)
			}
			brand.Palette = palette
		}
		return nil
	}
}

var insertBrand = statement{
	sqlite: "INSERT INTO brands (created_at, updated_at, name, appearance, theme, corners, font, background_fit, hide_app_name, " +
		"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id, " +
		"support_email, support_url, support_phone, footer_links, palette, custom_css) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	mysql: "INSERT INTO brands (created_at, updated_at, name, appearance, theme, corners, font, background_fit, hide_app_name, " +
		"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id, " +
		"support_email, support_url, support_phone, footer_links, palette, custom_css) " +
		"VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
	postgres: "INSERT INTO brands (created_at, updated_at, name, appearance, theme, corners, font, background_fit, hide_app_name, " +
		"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id, " +
		"support_email, support_url, support_phone, footer_links, palette, custom_css) " +
		"VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21) RETURNING id",
	mssql: "INSERT INTO brands (created_at, updated_at, name, appearance, theme, corners, font, background_fit, hide_app_name, " +
		"logo_asset_id, dark_logo_asset_id, favicon_asset_id, background_asset_id, regular_font_asset_id, bold_font_asset_id, " +
		"support_email, support_url, support_phone, footer_links, palette, custom_css) OUTPUT INSERTED.id " +
		"VALUES (@p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9, @p10, @p11, @p12, @p13, @p14, @p15, @p16, @p17, @p18, @p19, @p20, @p21)",
}

// updateBrand writes the whole row but created_at, which is dont-update.
var updateBrand = statement{
	sqlite: "UPDATE brands SET updated_at = ?, name = ?, appearance = ?, theme = ?, corners = ?, font = ?, background_fit = ?, " +
		"hide_app_name = ?, logo_asset_id = ?, dark_logo_asset_id = ?, favicon_asset_id = ?, background_asset_id = ?, regular_font_asset_id = ?, bold_font_asset_id = ?, " +
		"support_email = ?, support_url = ?, support_phone = ?, footer_links = ?, palette = ?, custom_css = ? WHERE id = ?",
	mysql: "UPDATE brands SET updated_at = ?, name = ?, appearance = ?, theme = ?, corners = ?, font = ?, background_fit = ?, " +
		"hide_app_name = ?, logo_asset_id = ?, dark_logo_asset_id = ?, favicon_asset_id = ?, background_asset_id = ?, regular_font_asset_id = ?, bold_font_asset_id = ?, " +
		"support_email = ?, support_url = ?, support_phone = ?, footer_links = ?, palette = ?, custom_css = ? WHERE id = ?",
	postgres: "UPDATE brands SET updated_at = $1, name = $2, appearance = $3, theme = $4, corners = $5, font = $6, background_fit = $7, " +
		"hide_app_name = $8, logo_asset_id = $9, dark_logo_asset_id = $10, favicon_asset_id = $11, background_asset_id = $12, regular_font_asset_id = $13, bold_font_asset_id = $14, " +
		"support_email = $15, support_url = $16, support_phone = $17, footer_links = $18, palette = $19, custom_css = $20 WHERE id = $21",
	mssql: "UPDATE brands SET updated_at = @p1, name = @p2, appearance = @p3, theme = @p4, corners = @p5, font = @p6, background_fit = @p7, " +
		"hide_app_name = @p8, logo_asset_id = @p9, dark_logo_asset_id = @p10, favicon_asset_id = @p11, background_asset_id = @p12, regular_font_asset_id = @p13, bold_font_asset_id = @p14, " +
		"support_email = @p15, support_url = @p16, support_phone = @p17, footer_links = @p18, palette = @p19, custom_css = @p20 WHERE id = @p21",
}

var selectBrandByID = statement{
	sqlite:   "SELECT " + brandColumns.sqlite + " FROM brands WHERE id = ?",
	mysql:    "SELECT " + brandColumns.mysql + " FROM brands WHERE id = ?",
	postgres: "SELECT " + brandColumns.postgres + " FROM brands WHERE id = $1",
	mssql:    "SELECT " + brandColumns.mssql + " FROM brands WHERE id = @p1",
}

// selectBrandByIDForUpdate is the locking read GetBrandByIDForUpdate runs, the lock in each
// engine's own grammar, as selectUserByIDForUpdate spells it.
var selectBrandByIDForUpdate = statement{
	sqlite:   "SELECT " + brandColumns.sqlite + " FROM brands WHERE id = ?",
	mysql:    "SELECT " + brandColumns.mysql + " FROM brands WHERE id = ? FOR UPDATE",
	postgres: "SELECT " + brandColumns.postgres + " FROM brands WHERE id = $1 FOR UPDATE",
	mssql:    "SELECT " + brandColumns.mssql + " FROM brands WITH (UPDLOCK, ROWLOCK) WHERE id = @p1",
}

var selectAllBrands = statement{
	sqlite:   "SELECT " + brandColumns.sqlite + " FROM brands ORDER BY id",
	mysql:    "SELECT " + brandColumns.mysql + " FROM brands ORDER BY id",
	postgres: "SELECT " + brandColumns.postgres + " FROM brands ORDER BY id",
	mssql:    "SELECT " + brandColumns.mssql + " FROM brands ORDER BY id",
}

// selectDefaultBrand is the brand the settings row points at, which an empty pointer joins to none.
var selectDefaultBrand = statement{
	sqlite: "SELECT " + qualifiedBrandColumns.sqlite + " FROM brands " +
		"INNER JOIN settings ON settings.default_brand_id = brands.id WHERE settings.id = ?",
	mysql: "SELECT " + qualifiedBrandColumns.mysql + " FROM brands " +
		"INNER JOIN settings ON settings.default_brand_id = brands.id WHERE settings.id = ?",
	postgres: "SELECT " + qualifiedBrandColumns.postgres + " FROM brands " +
		"INNER JOIN settings ON settings.default_brand_id = brands.id WHERE settings.id = $1",
	mssql: "SELECT " + qualifiedBrandColumns.mssql + " FROM brands " +
		"INNER JOIN settings ON settings.default_brand_id = brands.id WHERE settings.id = @p1",
}

var selectDefaultBrandID = statement{
	sqlite:   "SELECT default_brand_id FROM settings WHERE id = ?",
	mysql:    "SELECT default_brand_id FROM settings WHERE id = ?",
	postgres: "SELECT default_brand_id FROM settings WHERE id = $1",
	mssql:    "SELECT default_brand_id FROM settings WHERE id = @p1",
}

// updateDefaultBrandID binds the pointer, the time, then the settings row's id.
var updateDefaultBrandID = statement{
	sqlite:   "UPDATE settings SET default_brand_id = ?, updated_at = ? WHERE id = ?",
	mysql:    "UPDATE settings SET default_brand_id = ?, updated_at = ? WHERE id = ?",
	postgres: "UPDATE settings SET default_brand_id = $1, updated_at = $2 WHERE id = $3",
	mssql:    "UPDATE settings SET default_brand_id = @p1, updated_at = @p2 WHERE id = @p3",
}

var deleteBrand = statement{
	sqlite:   "DELETE FROM brands WHERE id = ?",
	mysql:    "DELETE FROM brands WHERE id = ?",
	postgres: "DELETE FROM brands WHERE id = $1",
	mssql:    "DELETE FROM brands WHERE id = @p1",
}

func (d *Database) CreateBrand(ctx context.Context, tx *sql.Tx, brand *record.Brand) error {

	if err := checkBrandPaletteWrite(brand.Palette); err != nil {
		return err
	}

	now := time.Now().UTC()

	originalCreatedAt := brand.CreatedAt
	originalUpdatedAt := brand.UpdatedAt
	brand.CreatedAt = sql.NullTime{Time: now, Valid: true}
	brand.UpdatedAt = sql.NullTime{Time: now, Valid: true}

	id, err := d.insert(ctx, tx, insertBrand, "brand",
		brand.CreatedAt, brand.UpdatedAt, brand.Name, brand.Appearance, brand.Theme,
		brand.Corners, brand.Font, brand.BackgroundFit, brand.HideAppName,
		brand.LogoAssetID, brand.DarkLogoAssetID, brand.FaviconAssetID,
		brand.BackgroundAssetID, brand.RegularFontAssetID, brand.BoldFontAssetID,
		brand.SupportEmail, brand.SupportURL, brand.SupportPhone, brand.FooterLinks, brand.Palette, brand.CustomCSS)
	if err != nil {
		brand.CreatedAt = originalCreatedAt
		brand.UpdatedAt = originalUpdatedAt
		return err
	}

	brand.ID = id
	return nil
}

func (d *Database) UpdateBrand(ctx context.Context, tx *sql.Tx, brand *record.Brand) error {

	if brand.ID == 0 {
		return errs.New("can't update brand with id 0")
	}

	if err := checkBrandPaletteWrite(brand.Palette); err != nil {
		return err
	}

	originalUpdatedAt := brand.UpdatedAt
	brand.UpdatedAt = sql.NullTime{Time: time.Now().UTC(), Valid: true}

	_, err := d.ExecSQL(ctx, tx, updateBrand.text(d.Dialect),
		brand.UpdatedAt, brand.Name, brand.Appearance, brand.Theme,
		brand.Corners, brand.Font, brand.BackgroundFit, brand.HideAppName,
		brand.LogoAssetID, brand.DarkLogoAssetID, brand.FaviconAssetID,
		brand.BackgroundAssetID, brand.RegularFontAssetID, brand.BoldFontAssetID,
		brand.SupportEmail, brand.SupportURL, brand.SupportPhone, brand.FooterLinks, brand.Palette, brand.CustomCSS,
		brand.ID)
	if err != nil {
		brand.UpdatedAt = originalUpdatedAt
		return errs.Wrap(err, "unable to update brand")
	}

	return nil
}

func (d *Database) GetBrandByID(ctx context.Context, tx *sql.Tx, brandID int64) (*record.Brand, error) {
	return queryOne(ctx, d, tx, selectBrandByID.text(d.Dialect), []any{brandID}, scanBrand(ctx), "brand")
}

// GetBrandByIDForUpdate reads the brand as last committed and takes its row for the rest of the
// caller's transaction, without writing it: a locking read, as GetUserByIDForUpdate is a user's. A
// brand update from a caller without authserver:manage decides on this row whether an
// administrator changed the footer links, support contact or custom CSS meanwhile (#946 decision
// 1).
//
// tx is required, for the reason GetUserByIDForUpdate gives.
func (d *Database) GetBrandByIDForUpdate(ctx context.Context, tx *sql.Tx, brandID int64) (*record.Brand, error) {

	if tx == nil {
		return nil, errs.New("a locking read of a brand requires a transaction: an autocommitted statement releases the row before the caller can decide on it")
	}

	return queryOne(ctx, d, tx, selectBrandByIDForUpdate.text(d.Dialect), []any{brandID}, scanBrand(ctx), "brand")
}

func (d *Database) GetAllBrands(ctx context.Context, tx *sql.Tx) ([]record.Brand, error) {
	return queryAll(ctx, d, tx, nil, selectAllBrands.text(d.Dialect), nil, scanBrand(ctx), "brand")
}

func (d *Database) GetDefaultBrand(ctx context.Context, tx *sql.Tx) (*record.Brand, error) {
	return queryOne(ctx, d, tx, selectDefaultBrand.text(d.Dialect), []any{int64(initialSettingsID)}, scanBrand(ctx), "brand")
}

// MakeBrandDefault moves the settings row's pointer to brandID, under the settings row's lock (#810
// decision 1).
//
// WHAT THE LOCK BUYS. DeleteBrand reads the pointer under the same lock before it deletes, so a
// move and a deletion of the brand it moves to are serialized: whichever takes the row second reads
// what the first committed. The move then finds the brand gone and answers ErrBrandNotFound, or the
// deletion finds the brand is the default and refuses it. Without the lock the deletion reads the
// pointer as it stood before the move and the foreign key refuses one of the two with an engine
// error instead. The brand is read after the lock is taken, so it is read as the deletions before
// it committed it; the foreign key still refuses a pointer to a brand that is gone.
//
// The pointer is read on the row this transaction has just written, so it is the committed one on
// every engine, MySQL's REPEATABLE READ included.
func (d *Database) MakeBrandDefault(ctx context.Context, tx *sql.Tx, brandID int64) (int64, error) {

	if tx == nil {
		return 0, errs.New("making a brand the default requires a transaction: the settings row's lock lasts as long as it does")
	}

	if err := d.AcquireSettingsRow(ctx, tx, initialSettingsID); err != nil {
		return 0, err
	}

	current, err := d.readDefaultBrandID(ctx, tx)
	if err != nil {
		return 0, err
	}
	if current.Valid && current.Int64 == brandID {
		return brandID, nil
	}

	brand, err := d.GetBrandByID(ctx, tx, brandID)
	if err != nil {
		return 0, err
	}
	if brand == nil {
		return 0, errs.WithStack(data.ErrBrandNotFound)
	}

	result, err := d.ExecSQL(ctx, tx, updateDefaultBrandID.text(d.Dialect),
		brandID, time.Now().UTC(), initialSettingsID)
	if err != nil {
		return 0, errs.Wrap(err, "unable to make the brand the default")
	}
	written, err := result.RowsAffected()
	if err != nil {
		return 0, errs.Wrap(err, "unable to get rows affected when making a brand the default")
	}
	if written == 0 {
		return 0, errs.New("there is no settings row to make a brand the default on")
	}

	return current.Int64, nil
}

// DeleteBrand deletes a brand that is not the default, reading the pointer under the settings
// row's lock, for the reason MakeBrandDefault gives (#810 decision 1).
//
// Under that same lock it first puts every client given the brand back on the default, and answers
// how many it moved (#812 decision 1). SetClientBrand takes the lock too, so an assignment of the
// brand either committed before and is moved and counted here, or comes after and finds the brand
// gone. The default brand is refused before any client is touched. A brand that is not there moves
// no client, since the foreign key lets none name it.
func (d *Database) DeleteBrand(ctx context.Context, tx *sql.Tx, brandID int64) (int, error) {

	if tx == nil {
		return 0, errs.New("deleting a brand requires a transaction: the settings row's lock lasts as long as it does")
	}

	if err := d.AcquireSettingsRow(ctx, tx, initialSettingsID); err != nil {
		return 0, err
	}

	current, err := d.readDefaultBrandID(ctx, tx)
	if err != nil {
		return 0, err
	}
	if current.Valid && current.Int64 == brandID {
		return 0, errs.WithStack(data.ErrDefaultBrandNotDeletable)
	}

	moved, err := d.clearBrandFromClients(ctx, tx, brandID)
	if err != nil {
		return 0, err
	}

	result, err := d.ExecSQL(ctx, tx, deleteBrand.text(d.Dialect), brandID)
	if err != nil {
		return 0, errs.Wrap(err, "unable to delete brand")
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, errs.Wrap(err, "unable to get rows affected when deleting a brand")
	}
	if deleted == 0 {
		return 0, errs.WithStack(data.ErrBrandNotFound)
	}

	return moved, nil
}

// readDefaultBrandID reads the settings row's pointer. A missing row reads as an empty pointer:
// there is no default to move from or to protect.
func (d *Database) readDefaultBrandID(ctx context.Context, tx *sql.Tx) (sql.NullInt64, error) {
	var id sql.NullInt64
	rows, err := d.QuerySQL(ctx, tx, selectDefaultBrandID.text(d.Dialect), int64(initialSettingsID))
	if err != nil {
		return id, errs.Wrap(err, "unable to read the default brand")
	}
	defer func() { _ = rows.Close() }()

	if rows.Next() {
		if err := rows.Scan(&id); err != nil {
			return id, errs.Wrap(err, "unable to scan the default brand")
		}
	}
	if err := rows.Err(); err != nil {
		return id, errs.Wrap(err, "unable to read the default brand")
	}
	return id, nil
}
