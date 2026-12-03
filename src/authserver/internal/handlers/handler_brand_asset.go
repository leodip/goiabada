package handlers

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"net/http"
	"net/url"
	"strconv"

	"github.com/leodip/goiabada/authserver/internal/record"
)

// brandFingerprintLength is the length in hex digits of a brand asset's and a brand stylesheet's
// fingerprint: the first twelve lower-case hex digits of its SHA-256.
const brandFingerprintLength = 12

// requestedBrandFingerprint reads the single v query parameter of r when it is twelve lower-case
// hexadecimal digits (#946 decision 4). A missing, repeated or malformed v, or a query string that
// cannot be parsed cleanly, answers ("", false) so the handler returns 404 before reading storage.
func requestedBrandFingerprint(r *http.Request) (string, bool) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", false
	}
	fingerprints := query["v"]
	if len(fingerprints) != 1 {
		return "", false
	}
	v := fingerprints[0]
	if len(v) != brandFingerprintLength {
		return "", false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return v, true
}

// brandFingerprintMatches reports whether requested equals current in constant time.
func brandFingerprintMatches(requested, current string) bool {
	return subtle.ConstantTimeCompare([]byte(requested), []byte(current)) == 1
}

// brandAssetDatabase is what a brand asset's public answer needs: the asset with its bytes.
type brandAssetDatabase interface {
	GetBrandAssetByID(ctx context.Context, tx *sql.Tx, assetID int64) (*record.BrandAsset, error)
}

// HandleBrandAssetGet answers a brand asset's bytes, at brandasset.Route, only when the request
// names both its id and its current content fingerprint in v (#946 decision 4): under the type its
// upload was validated as, with nosniff and kept for a year. Missing, repeated or malformed
// fingerprints are refused with a no-store 404 (ResourceNotFound) before anything is read from
// storage, and a fingerprint that does not match the stored asset's, compared in constant time,
// gets that same 404 an unknown asset gets. Whether a brand uses the asset is not asked: a request
// carrying the published URL is answered for an unattached file too (the URL is returned by the
// upload response, by the authenticated Admin API read GET /api/v1/admin/brand-assets/{id}, and by
// any brand that uses the file).
//
// A font is answered with Access-Control-Allow-Origin naming fontOrigin, the admin console's
// origin, so the console's pages may draw it: a browser loads a font from another origin only when
// the serving origin grants it (the Fetch Standard's CORS protocol). The grant names that one
// origin, carries no credentials and is on a font's answer alone, so no other site may use an
// operator's typeface from this server (#813 decision 8). An empty fontOrigin grants nothing.
func HandleBrandAssetGet(pageRenderer PageRenderer, database brandAssetDatabase, fontOrigin string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assetID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || assetID <= 0 {
			ResourceNotFound(w, r)
			return
		}
		requested, ok := requestedBrandFingerprint(r)
		if !ok {
			ResourceNotFound(w, r)
			return
		}

		asset, err := database.GetBrandAssetByID(r.Context(), nil, assetID)
		if err != nil {
			pageRenderer.InternalServerError(w, r, err)
			return
		}
		if asset == nil || !brandFingerprintMatches(requested, asset.Fingerprint) {
			ResourceNotFound(w, r)
			return
		}

		header := w.Header()
		header.Set("Content-Type", asset.ContentType)
		header.Set("X-Content-Type-Options", "nosniff")
		header.Set("Cache-Control", brandStylesheetCurrentCache)
		header.Set("Content-Length", strconv.Itoa(len(asset.Content)))
		if asset.Kind == record.BrandAssetKindFont && fontOrigin != "" {
			header.Set("Access-Control-Allow-Origin", fontOrigin)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(asset.Content)
	}
}
