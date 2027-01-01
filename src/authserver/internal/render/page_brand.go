package render

import (
	"context"
	"database/sql"
	"log/slog"

	"github.com/leodip/goiabada/authserver/internal/brandasset"
	"github.com/leodip/goiabada/authserver/internal/brandthemes"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/reqctx"
)

// DefaultBrandReader is what a page reads its look from: the default brand, the one the settings
// row points at, or nil when the pointer is empty. data.Database satisfies it.
type DefaultBrandReader interface {
	GetDefaultBrand(ctx context.Context, tx *sql.Tx) (*record.Brand, error)
}

// PageBrandReader is what a page reads its look from: the brand of the client its request names, its
// own or the default, beside the default brand itself, and the assets the brand's slots name, without
// their bytes (#813 decision 2). data.Database satisfies it.
type PageBrandReader interface {
	DefaultBrandReader
	GetClientPageBrand(ctx context.Context, tx *sql.Tx, clientIdentifier string) (*record.Brand, error)
	brandasset.SlotsReader
}

// RequestPageBrand answers what a page drawn in ctx takes from its brand: ClientPageBrand for the
// client ctx names (reqctx.PageClientIdentifier), or for none (#812). Both layouts and the form_post
// page are drawn through it, so the three agree.
func RequestPageBrand(ctx context.Context, brands PageBrandReader) PageBrand {
	return ClientPageBrand(ctx, brands, reqctx.PageClientIdentifier(ctx))
}

// ClientPageBrand answers what a page drawn for the client with clientIdentifier takes from its
// brand: the client's own brand, or the default, and the default brand when clientIdentifier is
// empty or names a client that is not there (#812). The pages a request names a client for are drawn
// through RequestPageBrand, and the public settings answer the admin console's own client's.
//
// A client brand that cannot be read leaves the page as an unreadable default brand does, automatic
// in main.css's colors with no brand stylesheet, and the fault is logged: a page is never refused
// over its look (#810).
func ClientPageBrand(ctx context.Context, brands PageBrandReader, clientIdentifier string) PageBrand {
	if brands == nil || clientIdentifier == "" {
		return DefaultPageBrand(ctx, brands)
	}
	brand, err := brands.GetClientPageBrand(ctx, nil, clientIdentifier)
	if err != nil {
		slog.ErrorContext(ctx, "unable to read the brand of the client a page is drawn for", "error", err)
		return PageBrand{}
	}
	if brand == nil {
		// A client that is not there, or one on the default while the settings row names none.
		return DefaultPageBrand(ctx, brands)
	}
	return pageBrandOf(ctx, brands, brand)
}

// PageBrand is what a page takes from its brand: the data-theme its html element carries,
// light or dark, or empty for automatic, and the path it links the brand's full stylesheet by after
// main.css, or empty for none. ColorsStylesheet is the path of the brand's colors-only stylesheet,
// which no page of the auth server links: the public settings carry it for the admin console's admin
// pages (#813 decision 9). Both are empty, or both are set.
//
// A page drawn in safe mode (pageSafeMode) links the brand's safe stylesheets in their place, and
// takes everything else from the brand as usual (#816 decision 1).
//
// Logo, DarkLogo and Favicon are the paths of the assets the brand's slots name, empty for an empty
// slot; DarkLogo is empty too while there is no Logo, which a write refuses (#813 decision 5).
// HideAppName is whether the app name's text gives way to the logo: the brand's switch, which has no
// effect while there is no logo, so the name never disappears with nothing in its place.
type PageBrand struct {
	DataTheme        string
	Stylesheet       string
	ColorsStylesheet string
	// The two stylesheets' safe-mode twins, without the brand's custom CSS, custom palette or uploaded font.
	SafeStylesheet       string
	SafeColorsStylesheet string
	Logo                 string
	DarkLogo             string
	Favicon              string
	HideAppName          bool
	// Background is whether the brand has a background image, whatever its fit and whether or not
	// the image loads: the footer is then drawn on a panel (#814 decision 6).
	Background bool
	// FooterLinks and the support contact are the brand's own, every label included, which the
	// footer under the card draws (#814 decisions 1 and 5). There is no fallback to another brand's.
	FooterLinks  record.BrandFooterLinks
	SupportEmail string
	SupportURL   string
	SupportPhone string
	// Email is what an email drawn in the brand takes from it besides the logo switch (#817), the
	// zero value for a brand that cannot be read.
	Email EmailLook
}

// DefaultPageBrand answers what a page drawn in ctx takes from the default brand brands reads: every
// page that names no client, through ClientPageBrand.
//
// A page whose brand cannot be read is still drawn, automatic and in main.css's colors, with no
// brand stylesheet (#810): a nil brands, an empty pointer, a failed read, and a stored theme that is
// none of the built-in ones, which names no stylesheet, as does a custom brand whose palette cannot
// be drawn (#815). The last ones are faults and are logged; the page itself is not one, so it is not
// refused over them.
func DefaultPageBrand(ctx context.Context, brands PageBrandReader) PageBrand {
	if brands == nil {
		return PageBrand{}
	}
	brand, err := brands.GetDefaultBrand(ctx, nil)
	if err != nil {
		slog.ErrorContext(ctx, "unable to read the default brand", "error", err)
		return PageBrand{}
	}
	if brand == nil {
		return PageBrand{}
	}
	return pageBrandOf(ctx, brands, brand)
}

// pageSafeMode answers whether ctx's pages are drawn in safe mode: every page while the operator's
// switch is on, and the pages of a sign-in that asked for it (#816 decision 3).
func pageSafeMode(ctx context.Context) bool {
	return reqctx.BrandSafeMode(ctx) || reqctx.PageSafeMode(ctx)
}

// pageBrandOf is what a page drawn in brand takes from it, or nothing when brandthemes cannot draw
// its colors: a stored theme that is none of the built-in ones, or a custom brand whose palette is
// missing or not whole. That names no stylesheet and is logged. In safe mode the brand's own
// stylesheets are not built, so a custom brand whose palette cannot be drawn is drawn safe all the
// same.
func pageBrandOf(ctx context.Context, assets brandasset.SlotsReader, brand *record.Brand) PageBrand {
	slots, err := brandasset.ReadSlots(ctx, assets, nil, brand)
	if err != nil {
		slog.ErrorContext(ctx, "unable to read the assets of the brand a page is drawn in", "brand_id", brand.ID, "error", err)
		return PageBrand{}
	}
	unlinkable := func(err error) PageBrand {
		slog.ErrorContext(ctx, "unable to link the brand's stylesheet", "brand_id", brand.ID, "error", err)
		return PageBrand{}
	}
	safeStylesheet, err := brandthemes.SafeStylesheetPath(brand, slots)
	if err != nil {
		return unlinkable(err)
	}
	safeColorsStylesheet, err := brandthemes.SafeColorsStylesheetPath(brand)
	if err != nil {
		return unlinkable(err)
	}
	page := PageBrand{
		Stylesheet:           safeStylesheet,
		ColorsStylesheet:     safeColorsStylesheet,
		SafeStylesheet:       safeStylesheet,
		SafeColorsStylesheet: safeColorsStylesheet,
	}
	if !pageSafeMode(ctx) {
		if page.Stylesheet, err = brandthemes.StylesheetPath(brand, slots); err != nil {
			return unlinkable(err)
		}
		if page.ColorsStylesheet, err = brandthemes.ColorsStylesheetPath(brand); err != nil {
			return unlinkable(err)
		}
	}

	// A dark logo is drawn in place of the logo in dark mode, so it is nothing without one, and the
	// switch hides the name only where a logo takes its place (#813 decision 5).
	if slots.Logo != nil {
		page.Logo = brandasset.Path(slots.Logo)
		if slots.DarkLogo != nil {
			page.DarkLogo = brandasset.Path(slots.DarkLogo)
		}
		page.HideAppName = brand.HideAppName
	}
	if slots.Favicon != nil {
		page.Favicon = brandasset.Path(slots.Favicon)
	}
	page.Background = slots.Background != nil
	page.FooterLinks = brand.FooterLinks
	page.SupportEmail = brand.SupportEmail
	page.SupportURL = brand.SupportURL
	page.SupportPhone = brand.SupportPhone
	// data-theme is written for light and dark alone, as ui.css reads it: automatic is no attribute,
	// so the device's preference decides.
	if brand.Appearance == record.BrandAppearanceLight || brand.Appearance == record.BrandAppearanceDark {
		page.DataTheme = string(brand.Appearance)
	}

	// An email follows no device, so it is drawn in one mode: a dark brand's dark palette and dark
	// logo, and a light or automatic brand's light ones; in safe mode as the page is (#817 decisions 4
	// and 6). The colors were drawn into the stylesheets above, so they can be read here.
	dark := brand.Appearance == record.BrandAppearanceDark
	modeColors := brandthemes.ModeColors
	if pageSafeMode(ctx) {
		modeColors = brandthemes.SafeModeColors
	}
	colors, err := modeColors(brand, dark)
	if err != nil {
		return unlinkable(err)
	}
	page.Email = EmailLook{Dark: dark, Colors: colors, Corners: brand.Corners, Font: brand.Font}
	if logo := slots.Logo; logo != nil {
		if dark && slots.DarkLogo != nil {
			logo = slots.DarkLogo
		}
		page.Email.Logo = brandasset.Path(logo)
		page.Email.LogoWidth, page.Email.LogoHeight = logo.Width, logo.Height
	}
	return page
}
