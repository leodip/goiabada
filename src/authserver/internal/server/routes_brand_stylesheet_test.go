package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/leodip/goiabada/authserver/internal/brandasset"
	"github.com/leodip/goiabada/authserver/internal/brandthemes"
	"github.com/leodip/goiabada/authserver/internal/data/mocks"
	"github.com/leodip/goiabada/authserver/internal/record"
	"github.com/leodip/goiabada/authserver/internal/sessionkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

// A brand's stylesheet is served as a static file is, only by its current fingerprint and with no
// session (#810, #946 decision 4): its answer is public and kept for a year, so a session cookie
// set on it would be stored and replayed by a shared cache to other visitors. The browser here
// carries the cookie of a browser session whose user session has ended, the one case the session
// middleware reissues the cookie on a read, to clear the dangling pointer. The stylesheet must be
// answered without any cookie, and without reading the settings or the session:
// datamocks.NewDatabase(t) fails the test on any call nobody expected, so the brand read is the
// only one the route may make, and missing, malformed or repeated fingerprints make none.
//
// The colors-only stylesheet is answered alike, at its own route (#813 decision 11), and so are the
// two safe ones (#816 decision 3).
func TestRegisterRoutes_TheBrandStylesheetCarriesNoBrowserSession(t *testing.T) {
	brand := record.NewBrand("Shop", record.BrandAppearanceAuto, "plum")
	brand.ID = 7
	brand.Corners = record.BrandCornersPill
	for _, stylesheet := range []struct {
		name string
		path func(*record.Brand) (string, error)
	}{
		{"full", func(brand *record.Brand) (string, error) {
			return brandthemes.StylesheetPath(brand, brandasset.Slots{})
		}},
		{"colors only", brandthemes.ColorsStylesheetPath},
		{"safe", func(brand *record.Brand) (string, error) {
			return brandthemes.SafeStylesheetPath(brand, brandasset.Slots{})
		}},
		{"safe colors only", brandthemes.SafeColorsStylesheetPath},
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(stylesheet.name+" "+method, func(t *testing.T) {
				database := datamocks.NewDatabase(t)
				database.On("GetBrandByID", mock.Anything, mock.Anything, int64(7)).Return(&brand, nil).Once()
				s := newRoutingTestServer(t, database)

				seed := httptest.NewRequest(http.MethodGet, "/", nil)
				session, err := s.sessionStore.Get(seed, sessionkeys.AuthServerSessionName)
				require.NoError(t, err)
				session.Values[sessionkeys.SessionIdentifier] = "ended-session"
				seeded := httptest.NewRecorder()
				require.NoError(t, s.sessionStore.Save(seed, seeded, session))
				cookies := seeded.Result().Cookies()
				require.Len(t, cookies, 1)

				target, err := stylesheet.path(&brand)
				require.NoError(t, err)
				request := httptest.NewRequest(method, target, nil)
				request.AddCookie(cookies[0])
				rr := httptest.NewRecorder()
				s.router.ServeHTTP(rr, request)

				require.Equal(t, http.StatusOK, rr.Code)
				assert.Equal(t, "public, max-age=31536000, immutable", rr.Header().Get("Cache-Control"))
				assert.Equal(t, "text/css; charset=utf-8", rr.Header().Get("Content-Type"))
				assert.Empty(t, rr.Header().Values("Set-Cookie"), "a publicly cacheable stylesheet sets no cookie")
			})
		}
	}
}

// Through the route table, each of a brand's four stylesheets refuses missing, malformed or
// repeated fingerprints before reading storage, and answers a wrong well-formed fingerprint with
// the same no-store 404, carrying no cookie, on GET and HEAD (#946 decision 4).
func TestRegisterRoutes_TheBrandStylesheetsRefuseAnyOtherFingerprint(t *testing.T) {
	brand := record.NewBrand("Shop", record.BrandAppearanceAuto, "plum")
	brand.ID = 7
	brand.Corners = record.BrandCornersPill
	for _, route := range []string{"stylesheet.css", "colors.css", "safe-stylesheet.css", "safe-colors.css"} {
		for _, tc := range []struct {
			name    string
			query   string
			readsDB bool
		}{
			{"wrong fingerprint", "?v=000000000000", true},
			{"no fingerprint", "", false},
			{"malformed fingerprint", "?v=0123456789AB", false},
			{"repeated fingerprint", "?v=0123456789ab&v=0123456789ab", false},
		} {
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				t.Run(route+" "+tc.name+" "+method, func(t *testing.T) {
					database := datamocks.NewDatabase(t)
					if tc.readsDB {
						database.On("GetBrandByID", mock.Anything, mock.Anything, int64(7)).Return(&brand, nil).Once()
					}
					s := newRoutingTestServer(t, database)

					rr := httptest.NewRecorder()
					s.router.ServeHTTP(rr, httptest.NewRequest(method, "/brand/7/"+route+tc.query, nil))

					require.Equal(t, http.StatusNotFound, rr.Code)
					assertNoStore(t, rr)
					assert.Empty(t, rr.Header().Values("Set-Cookie"))
				})
			}
		}
	}
}
