package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/handlers/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A brand asset is answered only by its id and its current content fingerprint (#946 decision 4):
// kept for a year, under the type its upload was validated as, with nosniff. Missing, repeated or
// malformed fingerprints are refused with a no-store 404 before reading storage, and any other
// fingerprint gets the same 404. A font is granted to the admin console's origin, and to no other,
// so the console's pages can draw it (#813 decision 8); an image carries no grant.

const consoleOrigin = "https://console.example.com"

var logoAsset = record.BrandAsset{
	ID: 12, Kind: record.BrandAssetKindLogo, ContentType: "image/png", Fingerprint: "0a1b2c3d4e5f",
	Width: 10, Height: 10, Content: []byte("\x89PNG\r\n\x1a\n-logo-bytes"),
}

var fontAsset = record.BrandAsset{
	ID: 13, Kind: record.BrandAssetKindFont, ContentType: "font/woff2", Fingerprint: "f0e1d2c3b4a5",
	Content: []byte("wOF2-font-bytes"),
}

func serveBrandAssetMethod(t *testing.T, method string, asset *record.BrandAsset, id, query string) *httptest.ResponseRecorder {
	t.Helper()
	database := datamocks.NewDatabase(t)
	if asset != nil {
		database.On("GetBrandAssetByID", mock.Anything, (*sql.Tx)(nil), asset.ID).Return(asset, nil).Once()
	}
	req := httptest.NewRequest(method, "/brand-assets/"+id+query, nil)
	req.SetPathValue("id", id)
	rr := httptest.NewRecorder()
	HandleBrandAssetGet(handlersmocks.NewPageRenderer(t), database, consoleOrigin).ServeHTTP(rr, req)
	return rr
}

func serveBrandAsset(t *testing.T, asset *record.BrandAsset, id, query string) *httptest.ResponseRecorder {
	t.Helper()
	return serveBrandAssetMethod(t, http.MethodGet, asset, id, query)
}

func assertResourceNotFoundNoStore(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusNotFound, rr.Code)
	sent := rr.Result().Header
	assert.Equal(t, "text/plain; charset=utf-8", sent.Get("Content-Type"))
	assert.Equal(t, []string{"no-store"}, sent.Values("Cache-Control"))
	assert.Equal(t, []string{"no-cache"}, sent.Values("Pragma"))
	assert.Empty(t, sent.Values("Access-Control-Allow-Origin"))
}

func TestHandleBrandAssetGet_AnswersTheBytesUnderTheirValidatedType(t *testing.T) {
	rr := serveBrandAsset(t, &logoAsset, "12", "?v=0a1b2c3d4e5f")

	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "image/png", rr.Header().Get("Content-Type"))
	assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "19", rr.Header().Get("Content-Length"))
	assert.Equal(t, "\x89PNG\r\n\x1a\n-logo-bytes", rr.Body.String())
	assert.Empty(t, rr.Header().Values("Set-Cookie"))

	rr = serveBrandAsset(t, &fontAsset, "13", "?v=f0e1d2c3b4a5")

	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, "font/woff2", rr.Header().Get("Content-Type"))
	assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "wOF2-font-bytes", rr.Body.String())
}

// Only the current fingerprint, named once as twelve lower-case hex digits, is answered, kept for
// a year (#946 decision 4). A wrong well-formed fingerprint gets the same no-store 404 an unknown
// asset gets, with no CORS grant; missing, repeated and malformed ones are refused before storage
// is read.
func TestHandleBrandAssetGet_AnswersOnlyTheCurrentFingerprint(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		t.Run("the current fingerprint "+method, func(t *testing.T) {
			rr := serveBrandAssetMethod(t, method, &logoAsset, "12", "?v=0a1b2c3d4e5f")

			require.Equal(t, http.StatusOK, rr.Code)
			assert.Equal(t, "public, max-age=31536000, immutable", rr.Header().Get("Cache-Control"))
			assert.Equal(t, "image/png", rr.Header().Get("Content-Type"))
			assert.Equal(t, "nosniff", rr.Header().Get("X-Content-Type-Options"))
			if method == http.MethodGet {
				assert.Equal(t, "\x89PNG\r\n\x1a\n-logo-bytes", rr.Body.String())
			}
		})

		t.Run("a wrong fingerprint "+method, func(t *testing.T) {
			rr := serveBrandAssetMethod(t, method, &logoAsset, "12", "?v=ffffffffffff")
			assertResourceNotFoundNoStore(t, rr)
			assert.NotContains(t, rr.Body.String(), "logo-bytes")

			// A wrong fingerprint on a font also leaks no CORS grant or font bytes.
			rr = serveBrandAssetMethod(t, method, &fontAsset, "13", "?v=000000000000")
			assertResourceNotFoundNoStore(t, rr)
			assert.NotContains(t, rr.Body.String(), "font-bytes")
		})

		// Missing, repeated or malformed v is refused before storage is read (passing asset=nil
		// leaves the strict database mock expecting zero calls).
		for _, tt := range []struct {
			name  string
			query string
		}{
			{"no fingerprint", ""},
			{"an empty fingerprint", "?v="},
			{"a short fingerprint", "?v=0a1b2c3d4e5"},
			{"a long fingerprint", "?v=0a1b2c3d4e5f0"},
			{"an upper-case fingerprint", "?v=0A1B2C3D4E5F"},
			{"a non-hex fingerprint", "?v=0a1b2c3d4e5g"},
			{"the fingerprint named twice", "?v=0a1b2c3d4e5f&v=0a1b2c3d4e5f"},
			{"two different fingerprints", "?v=0a1b2c3d4e5f&v=ffffffffffff"},
			{"a malformed query beside v", "?v=0a1b2c3d4e5f&v=%ZZ"},
		} {
			t.Run(tt.name+" "+method, func(t *testing.T) {
				rr := serveBrandAssetMethod(t, method, nil, "12", tt.query)
				assertResourceNotFoundNoStore(t, rr)
			})
		}
	}
}

// The font grant names the console's origin alone and carries no credentials; an image has none.
func TestHandleBrandAssetGet_GrantsAFontToTheConsoleAlone(t *testing.T) {
	rr := serveBrandAsset(t, &fontAsset, "13", "?v=f0e1d2c3b4a5")

	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, []string{consoleOrigin}, rr.Header().Values("Access-Control-Allow-Origin"))
	assert.Empty(t, rr.Header().Values("Access-Control-Allow-Credentials"))

	for _, image := range []record.BrandAsset{
		logoAsset,
		{ID: 14, Kind: record.BrandAssetKindFavicon, ContentType: "image/png", Fingerprint: "aaaaaaaaaaaa", Content: []byte("x")},
		{ID: 15, Kind: record.BrandAssetKindBackground, ContentType: "image/jpeg", Fingerprint: "bbbbbbbbbbbb", Content: []byte("x")},
	} {
		t.Run(string(image.Kind), func(t *testing.T) {
			rr := serveBrandAsset(t, &image, strconv.FormatInt(image.ID, 10), "?v="+image.Fingerprint)

			require.Equal(t, http.StatusOK, rr.Code)
			assert.Empty(t, rr.Header().Values("Access-Control-Allow-Origin"))
		})
	}
}

func TestHandleBrandAssetGet_NotFound(t *testing.T) {
	t.Run("no such asset", func(t *testing.T) {
		database := datamocks.NewDatabase(t)
		database.On("GetBrandAssetByID", mock.Anything, (*sql.Tx)(nil), int64(99)).Return(nil, nil).Once()
		req := httptest.NewRequest(http.MethodGet, "/brand-assets/99?v=0123456789ab", nil)
		req.SetPathValue("id", "99")
		rr := httptest.NewRecorder()
		HandleBrandAssetGet(handlersmocks.NewPageRenderer(t), database, consoleOrigin).ServeHTTP(rr, req)

		assertResourceNotFoundNoStore(t, rr)
	})

	for _, id := range []string{"abc", "0", "-1", "1.5"} {
		t.Run("the id "+id, func(t *testing.T) {
			rr := serveBrandAsset(t, nil, id, "?v=0123456789ab")

			assertResourceNotFoundNoStore(t, rr)
		})
	}
}

func TestHandleBrandAssetGet_AReadThatFailsIsA500(t *testing.T) {
	database := datamocks.NewDatabase(t)
	failure := errors.New("connection refused")
	database.On("GetBrandAssetByID", mock.Anything, (*sql.Tx)(nil), int64(12)).Return(nil, failure).Once()
	pageRenderer := handlersmocks.NewPageRenderer(t)
	pageRenderer.On("InternalServerError", mock.Anything, mock.Anything, mock.MatchedBy(func(err error) bool {
		return errors.Is(err, failure)
	})).Once()

	req := httptest.NewRequest(http.MethodGet, "/brand-assets/12?v=0a1b2c3d4e5f", nil)
	req.SetPathValue("id", "12")
	HandleBrandAssetGet(pageRenderer, database, consoleOrigin).ServeHTTP(httptest.NewRecorder(), req)
}

// With no console origin to grant, a font is answered with no grant at all, never a wildcard.
func TestHandleBrandAssetGet_NoOriginToGrantGrantsNothing(t *testing.T) {
	database := datamocks.NewDatabase(t)
	database.On("GetBrandAssetByID", mock.Anything, (*sql.Tx)(nil), int64(13)).Return(&fontAsset, nil).Once()
	req := httptest.NewRequest(http.MethodGet, "/brand-assets/13?v=f0e1d2c3b4a5", nil)
	req.SetPathValue("id", "13")
	rr := httptest.NewRecorder()
	HandleBrandAssetGet(handlersmocks.NewPageRenderer(t), database, "").ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	assert.Empty(t, rr.Header().Values("Access-Control-Allow-Origin"))
}
