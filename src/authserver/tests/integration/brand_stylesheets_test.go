package integration

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/fake"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A brand's four stylesheets end to end (#813 decision 9, #946 decision 4): the full one, which the
// auth server's pages link, sets the colors, the corners and the font; the colors-only one sets the
// colors alone; and their two safe-mode twins set the safe versions. The public settings name all
// four, and each is answered only by its current fingerprint, kept for a year, with no cookie. Any
// other fingerprint, or none, gets a no-store 404.

// fetchPublicResource loads url with method and answers its status, body and headers.
func fetchPublicResource(t *testing.T, browser *http.Client, method, target string) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, target, nil)
	require.NoError(t, err)
	resp, err := browser.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, string(body), resp.Header
}

// getStylesheet loads url, a stylesheet or the public settings, and answers its status, its body and
// its headers.
func getStylesheet(t *testing.T, browser *http.Client, url string) (int, string, http.Header) {
	t.Helper()
	return fetchPublicResource(t, browser, http.MethodGet, url)
}

func TestBrandStylesheets_TheFullOneDrawsTheKitAndTheColorsOneTheColorsAlone(t *testing.T) {
	kit := record.NewBrand("Kit "+fake.LetterN(10), record.BrandAppearanceDark, "plum")
	kit.Corners = record.BrandCornersPill
	kit.Font = record.BrandFontSerif
	brand := makeDefaultBrandOf(t, &kit)
	base := appConfig.AuthServer.BaseURL
	browser := createHTTPClient(t)
	id := strconv.FormatInt(brand.ID, 10)

	status, settings, _ := getStylesheet(t, browser, base+"/api/public/settings")
	require.Equal(t, http.StatusOK, status)
	var published struct {
		Brand struct {
			StylesheetURL           string `json:"stylesheetUrl"`
			ColorsStylesheetURL     string `json:"colorsStylesheetUrl"`
			SafeStylesheetURL       string `json:"safeStylesheetUrl"`
			SafeColorsStylesheetURL string `json:"safeColorsStylesheetUrl"`
		} `json:"brand"`
	}
	require.NoError(t, json.Unmarshal([]byte(settings), &published))
	assert.Regexp(t, `^`+regexp.QuoteMeta(base)+`/brand/`+id+`/stylesheet\.css\?v=[0-9a-f]{12}$`, published.Brand.StylesheetURL)
	assert.Regexp(t, `^`+regexp.QuoteMeta(base)+`/brand/`+id+`/colors\.css\?v=[0-9a-f]{12}$`, published.Brand.ColorsStylesheetURL)
	assert.Regexp(t, `^`+regexp.QuoteMeta(base)+`/brand/`+id+`/safe-stylesheet\.css\?v=[0-9a-f]{12}$`, published.Brand.SafeStylesheetURL)
	assert.Regexp(t, `^`+regexp.QuoteMeta(base)+`/brand/`+id+`/safe-colors\.css\?v=[0-9a-f]{12}$`, published.Brand.SafeColorsStylesheetURL)

	// The auth server's own pages link the full one.
	page := loadPage(t, browser, base+"/no-such-page-"+fake.LetterN(8))
	defer func() { _ = page.Body.Close() }()
	head := readBrandedPageHead(t, page)
	require.Len(t, head.stylesheets, 2, "main.css, then the brand's stylesheet")
	assert.Equal(t, published.Brand.StylesheetURL, base+head.stylesheets[1])

	status, full, header := getStylesheet(t, browser, published.Brand.StylesheetURL)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "text/css; charset=utf-8", header.Get("Content-Type"))
	assert.Equal(t, "public, max-age=31536000, immutable", header.Get("Cache-Control"))
	assert.Empty(t, header.Values("Set-Cookie"))
	assert.Contains(t, full, "--color-brand: #7a3aa8;")
	assert.Contains(t, full, "  --radius-control: 9999px;\n  --radius-panel: 1.5rem;\n")
	assert.Contains(t, full, "  --font-sans: Charter, 'Bitstream Charter', 'Sitka Text', Cambria, serif;\n")

	status, colors, header := getStylesheet(t, browser, published.Brand.ColorsStylesheetURL)
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "text/css; charset=utf-8", header.Get("Content-Type"))
	assert.Equal(t, "public, max-age=31536000, immutable", header.Get("Cache-Control"))
	assert.Empty(t, header.Values("Set-Cookie"))
	assert.Contains(t, colors, "--color-brand: #7a3aa8;")
	assert.Contains(t, colors, "--color-brand: #cda4f0;")
	assert.NotContains(t, colors, "--radius-")
	assert.NotContains(t, colors, "--font-")
	assert.Equal(t, full[:len(colors)], colors, "the full stylesheet is the colors, then the kit")

	// All four routes answer their current fingerprint on GET and HEAD, and refuse a wrong,
	// malformed, repeated or missing fingerprint with a no-store 404.
	for _, route := range []struct {
		name      string
		published string
		bare      string
	}{
		{"full", published.Brand.StylesheetURL, base + "/brand/" + id + "/stylesheet.css"},
		{"colors", published.Brand.ColorsStylesheetURL, base + "/brand/" + id + "/colors.css"},
		{"safe", published.Brand.SafeStylesheetURL, base + "/brand/" + id + "/safe-stylesheet.css"},
		{"safe colors", published.Brand.SafeColorsStylesheetURL, base + "/brand/" + id + "/safe-colors.css"},
	} {
		headStatus, headBody, headHeader := fetchPublicResource(t, browser, http.MethodHead, route.published)
		require.Equal(t, http.StatusOK, headStatus, "HEAD "+route.name)
		assert.Empty(t, headBody, "HEAD "+route.name)
		assert.Equal(t, "text/css; charset=utf-8", headHeader.Get("Content-Type"), "HEAD "+route.name)
		assert.Equal(t, "public, max-age=31536000, immutable", headHeader.Get("Cache-Control"), "HEAD "+route.name)
		assert.Empty(t, headHeader.Values("Set-Cookie"), "HEAD "+route.name)

		for _, rejected := range []string{
			route.bare + "?v=000000000000",
			route.bare + "?v=not-a-hex",
			route.published + "&v=000000000000",
			route.bare,
		} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				refusedStatus, refusedBody, refusedHeader := fetchPublicResource(t, browser, method, rejected)
				assert.Equal(t, http.StatusNotFound, refusedStatus, method+" "+rejected)
				assert.Equal(t, "no-store", refusedHeader.Get("Cache-Control"), method+" "+rejected)
				assert.Equal(t, "no-cache", refusedHeader.Get("Pragma"), method+" "+rejected)
				assert.NotContains(t, refusedBody, "--color-", method+" "+rejected)
			}
		}
	}

	// An unknown brand has none.
	status, _, header = getStylesheet(t, browser, base+"/brand/999999999/colors.css?v=0123456789ab")
	assert.Equal(t, http.StatusNotFound, status)
	assert.Equal(t, "no-store", header.Get("Cache-Control"))
}
