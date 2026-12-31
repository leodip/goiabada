package handlers

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/brandasset"
	"github.com/leodip/goiabada/authserver/internal/brandthemes"
	"github.com/leodip/goiabada/authserver/internal/record"
)

// brandStylesheetDatabase is what a brand's stylesheet needs: the brand, and the assets its slots
// name, without their bytes, which the full one draws its background and font from.
type brandStylesheetDatabase interface {
	GetBrandByID(ctx context.Context, tx *sql.Tx, brandID int64) (*record.Brand, error)
	brandasset.SlotsReader
}

// brandStylesheetCurrentCache is the answer to a request naming the stylesheet or asset as it is
// now: its URL changes whenever its contents do, so a browser may keep it for a year without asking
// again (#810 decision 7, #946 decision 4).
const brandStylesheetCurrentCache = "public, max-age=31536000, immutable"

// HandleBrandStylesheetGet answers a brand's full stylesheet, at brandthemes.StylesheetRoute, only
// when the request names its id and its current fingerprint in v (#946 decision 4): the colors of
// the brand's theme, or none for Blueberry, whose are main.css's, or a custom brand's stored
// palette (#815), and its corners, font, background (#813 decision 9) and custom CSS (#816), with
// the font and the background drawn from the assets its slots name. The auth server's pages and the admin console's end-user pages link
// it. A brand that does not exist, a non-matching fingerprint or a stored brand whose colors
// brandthemes cannot draw (an unknown theme, or a custom brand whose palette is missing or not
// whole, which is logged) gets a no-store 404; a failure to read storage stays a 500.
func HandleBrandStylesheetGet(pageRenderer PageRenderer, database brandStylesheetDatabase) http.HandlerFunc {
	return serveBrandStylesheet(pageRenderer, database, true, brandthemes.FullStylesheet)
}

// HandleBrandColorsStylesheetGet answers a brand's colors-only stylesheet, at
// brandthemes.ColorsStylesheetRoute, as HandleBrandStylesheetGet answers the full one: the colors of
// the brand's theme and nothing of its kit, which the admin console's admin pages link, so they
// never receive the kit (#813 decision 9).
func HandleBrandColorsStylesheetGet(pageRenderer PageRenderer, database brandStylesheetDatabase) http.HandlerFunc {
	return serveBrandStylesheet(pageRenderer, database, false, func(brand *record.Brand, _ brandasset.Slots) (brandthemes.Stylesheet, error) {
		return brandthemes.ColorsStylesheet(brand)
	})
}

// HandleBrandSafeStylesheetGet answers a brand's safe full stylesheet, at
// brandthemes.SafeStylesheetRoute, as HandleBrandStylesheetGet answers the full one: the brand without
// its custom CSS, in Blueberry's colors in place of a custom palette and System UI in place of an
// uploaded font, which a page drawn in safe mode links (#816 decision 1).
func HandleBrandSafeStylesheetGet(pageRenderer PageRenderer, database brandStylesheetDatabase) http.HandlerFunc {
	return serveBrandStylesheet(pageRenderer, database, true, brandthemes.SafeFullStylesheet)
}

// HandleBrandSafeColorsStylesheetGet answers a brand's safe colors-only stylesheet, at
// brandthemes.SafeColorsStylesheetRoute, as HandleBrandColorsStylesheetGet answers the colors-only
// one: Blueberry's colors in place of a custom palette, which the admin console's admin pages link in
// safe mode (#816 decision 2).
func HandleBrandSafeColorsStylesheetGet(pageRenderer PageRenderer, database brandStylesheetDatabase) http.HandlerFunc {
	return serveBrandStylesheet(pageRenderer, database, false, func(brand *record.Brand, _ brandasset.Slots) (brandthemes.Stylesheet, error) {
		return brandthemes.SafeColorsStylesheet(brand)
	})
}

// serveBrandStylesheet answers the stylesheet stylesheetOf builds for the brand the path names,
// only when the request names its current fingerprint in v, kept for a year (#946 decision 4). An
// id that is not a positive integer, or a missing, repeated or malformed v, is refused with a
// no-store 404 (ResourceNotFound) before anything is read from storage. A brand that does not
// exist, a stored brand whose stylesheet cannot be built (logged as an error), or a fingerprint
// that does not match the built stylesheet's in constant time gets that same 404. A storage read
// failure stays a 500.
func serveBrandStylesheet(pageRenderer PageRenderer, database brandStylesheetDatabase, readSlots bool,
	stylesheetOf func(*record.Brand, brandasset.Slots) (brandthemes.Stylesheet, error)) http.HandlerFunc {

	return func(w http.ResponseWriter, r *http.Request) {
		brandID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || brandID <= 0 {
			ResourceNotFound(w, r)
			return
		}
		requested, ok := requestedBrandFingerprint(r)
		if !ok {
			ResourceNotFound(w, r)
			return
		}

		brand, err := database.GetBrandByID(r.Context(), nil, brandID)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		if brand == nil {
			ResourceNotFound(w, r)
			return
		}

		var slots brandasset.Slots
		if readSlots {
			slots, err = brandasset.ReadSlots(r.Context(), database, nil, brand)
			if err != nil {
				pageRenderer.InternalServerError(w, r, err)
				return
			}
		}

		stylesheet, err := stylesheetOf(brand, slots)
		if err != nil {
			slog.ErrorContext(r.Context(), "unable to build the brand's stylesheet", "brand_id", brand.ID, "error", err)
			ResourceNotFound(w, r)
			return
		}
		if !brandFingerprintMatches(requested, stylesheet.Fingerprint) {
			ResourceNotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", brandStylesheetCurrentCache)
		w.Header().Set("Content-Length", strconv.Itoa(len(stylesheet.CSS)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(stylesheet.CSS))
	}
}
